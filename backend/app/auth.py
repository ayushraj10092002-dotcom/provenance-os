"""Authentication, JWT, API key, and per-creator Ed25519 identity management."""

import hmac
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit import record_audit_event
from .database import ApiKeyRecord, CreatorKeyRecord, UserRecord, get_db
from .hashing import compute_sha256, generate_creator_keypair, get_jwt_secret
from .models import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeySummary,
    AuthResponse,
    CreatorKeySummary,
    KeyRotateResponse,
    KeyStatus,
    UserLoginRequest,
    UserMeResponse,
    UserProfile,
    UserRegisterRequest,
)

_JWT_ALGORITHM = "HS256"
_DEFAULT_EXPIRE_MINUTES = 1440
_EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_API_KEY_PREFIX = "pos_live_"

_bearer_scheme = HTTPBearer(auto_error=False)
_api_key_scheme = APIKeyHeader(name="X-API-Key", auto_error=False)


def hash_password(password: str) -> str:
    """Hash a plaintext password securely with bcrypt (enforcing 72-byte limit)."""
    encoded = password.encode("utf-8")
    if len(encoded) > 72:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at most 72 bytes.",
        )
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(encoded, salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    encoded = password.encode("utf-8")
    if len(encoded) > 72:
        return False
    try:
        return bcrypt.checkpw(encoded, password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: UserRecord) -> str:
    """Mint a signed HS256 JWT access token for the given user."""
    expire_minutes = int(os.getenv("JWT_EXPIRE_MINUTES", str(_DEFAULT_EXPIRE_MINUTES)))
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.id,
        "email": user.email,
        "name": user.name,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=_JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Decode and validate an HS256 JWT access token with required claims."""
    try:
        return jwt.decode(
            token,
            get_jwt_secret(),
            algorithms=[_JWT_ALGORITHM],
            options={"require": ["sub", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def build_user_profile(user: UserRecord) -> UserProfile:
    """Construct public UserProfile including the creator's active Ed25519 public key."""
    key_record = user.creator_key
    if key_record is None:
        raise RuntimeError(f"Missing Ed25519 key record for user {user.id}")
    key_status: KeyStatus = "revoked" if key_record.status == "revoked" else "active"
    return UserProfile(
        id=user.id,
        name=user.name,
        email=user.email,
        created_at=user.created_at,
        public_key_hex=key_record.public_key_hex,
        public_key_pem=key_record.public_key_pem,
        key_fingerprint=key_record.key_fingerprint,
        key_status=key_status,
    )


def build_key_history(db: Session, user: UserRecord) -> list[CreatorKeySummary]:
    """Return active and revoked Ed25519 key lifecycle records for the creator."""
    rows = db.scalars(
        select(CreatorKeyRecord)
        .where(CreatorKeyRecord.user_id == user.id)
        .order_by(CreatorKeyRecord.id.desc())
    ).all()
    history: list[CreatorKeySummary] = []
    for item in rows:
        status_val: KeyStatus = "revoked" if item.status == "revoked" else "active"
        history.append(
            CreatorKeySummary(
                id=item.id,
                public_key_hex=item.public_key_hex,
                public_key_pem=item.public_key_pem,
                key_fingerprint=item.key_fingerprint,
                status=status_val,
                created_at=item.created_at,
                rotated_at=item.rotated_at,
                revoked_at=item.revoked_at,
            )
        )
    return history


def register_creator(db: Session, payload: UserRegisterRequest) -> AuthResponse:
    """Create a new user account, generate an Ed25519 keypair, and return a JWT."""
    normalized_email = payload.email.strip().lower()
    clean_name = payload.name.strip()
    if len(clean_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Creator name must be at least 2 non-whitespace characters.",
        )
    if not _EMAIL_REGEX.match(normalized_email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid email address.",
        )

    existing = db.scalar(select(UserRecord).where(UserRecord.email == normalized_email))
    if existing is not None:
        record_audit_event(
            db,
            action="auth_register",
            outcome="failure",
            actor_email=normalized_email,
            metadata={"reason": "email_already_registered"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email is already registered.",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    user_id = str(uuid.uuid4())
    key_bundle = generate_creator_keypair()

    user = UserRecord(
        id=user_id,
        name=payload.name.strip(),
        email=normalized_email,
        password_hash=hash_password(payload.password),
        created_at=now_iso,
    )
    creator_key = CreatorKeyRecord(
        user_id=user_id,
        encrypted_private_key=key_bundle["encrypted_private_key"],
        public_key_hex=key_bundle["public_key_hex"],
        public_key_pem=key_bundle["public_key_pem"],
        key_fingerprint=key_bundle["key_fingerprint"],
        status="active",
        created_at=now_iso,
    )

    db.add(user)
    db.add(creator_key)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        action="auth_register",
        outcome="success",
        actor_email=user.email,
        metadata={"user_id": user.id, "key_fingerprint": creator_key.key_fingerprint},
    )

    token = create_access_token(user)
    return AuthResponse(access_token=token, user=build_user_profile(user))


def authenticate_creator(db: Session, payload: UserLoginRequest) -> AuthResponse:
    """Authenticate an existing creator by email and password, returning a JWT."""
    normalized_email = payload.email.strip().lower()
    user = db.scalar(select(UserRecord).where(UserRecord.email == normalized_email))
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_event(
            db,
            action="auth_login",
            outcome="failure",
            actor_email=normalized_email,
            metadata={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    record_audit_event(
        db,
        action="auth_login",
        outcome="success",
        actor_email=user.email,
        metadata={"user_id": user.id},
    )
    token = create_access_token(user)
    return AuthResponse(access_token=token, user=build_user_profile(user))


def create_api_key_for_user(
    db: Session, user: UserRecord, payload: ApiKeyCreateRequest
) -> ApiKeyCreateResponse:
    """Generate a scoped pos_live_... API key, storing only its SHA-256 hash in SQLite."""
    raw_key = f"pos_live_{secrets.token_urlsafe(32)}"
    key_hash = compute_sha256(raw_key)
    key_prefix = raw_key[:17]
    now_iso = datetime.now(timezone.utc).isoformat()
    scopes_clean = [scope.strip() for scope in payload.scopes if scope.strip()] or [
        "artifacts:write",
        "ledger:read",
    ]

    record = ApiKeyRecord(
        id=str(uuid.uuid4()),
        user_id=user.id,
        name=payload.name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=",".join(scopes_clean),
        created_at=now_iso,
        last_used_at=None,
        revoked=False,
    )
    db.add(record)
    db.commit()

    record_audit_event(
        db,
        action="api_key_created",
        outcome="success",
        actor_email=user.email,
        metadata={"api_key_id": record.id, "key_prefix": record.key_prefix, "name": record.name},
    )

    return ApiKeyCreateResponse(
        id=record.id,
        name=record.name,
        key_prefix=record.key_prefix,
        api_key=raw_key,
        scopes=scopes_clean,
        created_at=record.created_at,
    )


def rotate_creator_key(db: Session, user: UserRecord) -> KeyRotateResponse:
    """Revoke current active Ed25519 key(s) and provision a fresh active keypair."""
    now_iso = datetime.now(timezone.utc).isoformat()
    active_keys = db.scalars(
        select(CreatorKeyRecord)
        .where(CreatorKeyRecord.user_id == user.id, CreatorKeyRecord.status == "active")
        .order_by(CreatorKeyRecord.id.desc())
    ).all()

    previous_fingerprint: Optional[str] = active_keys[0].key_fingerprint if active_keys else None
    for old_key in active_keys:
        old_key.status = "revoked"
        old_key.rotated_at = now_iso
        old_key.revoked_at = now_iso

    new_bundle = generate_creator_keypair()
    new_key = CreatorKeyRecord(
        user_id=user.id,
        encrypted_private_key=new_bundle["encrypted_private_key"],
        public_key_hex=new_bundle["public_key_hex"],
        public_key_pem=new_bundle["public_key_pem"],
        key_fingerprint=new_bundle["key_fingerprint"],
        status="active",
        created_at=now_iso,
    )
    db.add(new_key)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        action="key_rotated",
        outcome="success",
        actor_email=user.email,
        metadata={
            "previous_fingerprint": previous_fingerprint,
            "new_fingerprint": new_key.key_fingerprint,
        },
    )

    return KeyRotateResponse(
        message="Ed25519 keypair rotated; previous key marked revoked while historical proofs remain verifiable.",
        user=build_user_profile(user),
        previous_key_fingerprint=previous_fingerprint,
        key_history=build_key_history(db, user),
    )


def build_user_me(db: Session, user: UserRecord) -> UserMeResponse:
    """Return authenticated user profile, key lifecycle history, and issued API keys."""
    records = db.scalars(
        select(ApiKeyRecord)
        .where(ApiKeyRecord.user_id == user.id)
        .order_by(ApiKeyRecord.created_at.desc())
    ).all()
    summaries = [
        ApiKeySummary(
            id=item.id,
            name=item.name,
            key_prefix=item.key_prefix,
            scopes=[s for s in item.scopes.split(",") if s],
            created_at=item.created_at,
            last_used_at=item.last_used_at,
            revoked=item.revoked,
        )
        for item in records
    ]
    return UserMeResponse(
        user=build_user_profile(user),
        api_keys=summaries,
        key_history=build_key_history(db, user),
    )


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    api_key: Optional[str] = Security(_api_key_scheme),
) -> UserRecord:
    """Authenticate via Authorization: Bearer <jwt> or X-API-Key: <pos_live_...>."""
    if bearer and bearer.credentials:
        claims = decode_access_token(bearer.credentials)
        user_id = claims.get("sub")
        if not isinstance(user_id, str) or not user_id.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token missing valid subject claim.",
            )
        user = db.get(UserRecord, user_id)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated user no longer exists.",
            )
        request.state.auth_scopes = {"*"}
        return user

    if api_key:
        trimmed_key = api_key.strip()
        if not trimmed_key.startswith(_API_KEY_PREFIX) or len(trimmed_key) < 24:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked X-API-Key.",
            )
        key_hash = compute_sha256(trimmed_key)
        key_record = db.scalar(
            select(ApiKeyRecord).where(
                ApiKeyRecord.key_hash == key_hash,
                ApiKeyRecord.revoked.is_(False),
            )
        )
        if key_record is None or not hmac.compare_digest(key_hash, key_record.key_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked X-API-Key.",
            )
        key_record.last_used_at = datetime.now(timezone.utc).isoformat()
        db.commit()
        user = db.get(UserRecord, key_record.user_id)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API key owner no longer exists.",
            )
        request.state.auth_scopes = {
            s.strip() for s in key_record.scopes.split(",") if s.strip()
        }
        return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required. Provide Bearer token or X-API-Key header.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_scope(required_scope: str):
    """Dependency enforcing API key scopes while permitting full JWT sessions."""

    def _checker(
        request: Request,
        current_user: UserRecord = Depends(get_current_user),
    ) -> UserRecord:
        scopes: set[str] = getattr(request.state, "auth_scopes", set())
        if "*" not in scopes and required_scope not in scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key lacks required scope '{required_scope}'.",
            )
        return current_user

    return _checker
