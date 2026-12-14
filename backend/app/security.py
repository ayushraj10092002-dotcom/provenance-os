"""In-memory rate limiting and HTTP security header middleware for ProvenanceOS."""

import os
import threading
import time
from collections import defaultdict, deque

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

_WINDOW_SECONDS = 60.0
_MAX_TRACKED_BUCKETS = 10_000


class SlidingWindowRateLimiter:
    """Thread-safe bounded in-memory sliding-window rate limiter keyed by IP and bucket."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune_stale(self, cutoff: float) -> None:
        stale_keys = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
        for k in stale_keys:
            del self._hits[k]

    def check(self, key: str, limit: int, window_seconds: float = _WINDOW_SECONDS) -> tuple[bool, int]:
        """Record a hit and return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            if len(self._hits) >= _MAX_TRACKED_BUCKETS:
                self._prune_stale(cutoff)
                if len(self._hits) >= _MAX_TRACKED_BUCKETS:
                    self._hits.clear()

            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


def _client_ip(request: Request) -> str:
    # Only honor X-Forwarded-For when explicitly behind a trusted reverse proxy.
    if os.getenv("TRUST_PROXY_HEADERS", "false").strip().lower() == "true":
        forwarded = request.headers.get("x-forwarded-for", "").strip()
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class SecurityAndRateLimitMiddleware(BaseHTTPMiddleware):
    """Applies sliding-window rate limits on sensitive endpoints plus security headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        method = request.method.upper()

        if method != "OPTIONS":
            limit: int | None = None
            bucket_name: str | None = None

            if path.startswith("/auth/"):
                limit = int(os.getenv("RATE_LIMIT_AUTH_PER_MIN", "20"))
                bucket_name = "auth"
            elif path.startswith("/artifacts") and method == "POST":
                limit = int(os.getenv("RATE_LIMIT_ARTIFACTS_PER_MIN", "30"))
                bucket_name = "artifacts"
            elif path.startswith("/verify/") and method == "POST":
                limit = int(os.getenv("RATE_LIMIT_VERIFY_PER_MIN", "60"))
                bucket_name = "verify"

            if limit is not None and bucket_name is not None and limit > 0:
                allowed, retry_after = rate_limiter.check(
                    f"{bucket_name}:{_client_ip(request)}",
                    limit=limit,
                )
                if not allowed:
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={"detail": "Rate limit exceeded. Please retry shortly."},
                        headers={"Retry-After": str(retry_after)},
                    )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        if path.startswith("/auth/"):
            response.headers["Cache-Control"] = "no-store"

        return response
