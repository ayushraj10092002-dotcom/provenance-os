#!/usr/bin/env bash
# Launch ProvenanceOS backend (FastAPI) and frontend (Vite) concurrently for local use.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"

if [[ -d "/opt/homebrew/bin" ]]; then
  export PATH="/opt/homebrew/bin:$PATH"
fi

if [[ ! -x "$BACKEND_DIR/.venv/bin/uvicorn" ]]; then
  echo "[ERROR] Missing backend virtualenv at $BACKEND_DIR/.venv" >&2
  echo "Run: cd provenance-os/backend && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "[ERROR] npm not found on PATH." >&2
  exit 1
fi

BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
APP_ENV="${APP_ENV:-development}"
DEV_MODE="${DEV_MODE:-true}"

BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  local exit_code=$?
  trap - SIGINT SIGTERM EXIT
  for pid in "$FRONTEND_PID" "$BACKEND_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill -TERM "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  exit "$exit_code"
}

trap cleanup SIGINT SIGTERM EXIT

echo "[ProvenanceOS] Starting FastAPI backend on http://127.0.0.1:$BACKEND_PORT (APP_ENV=$APP_ENV, DEV_MODE=$DEV_MODE)..."
(
  cd "$BACKEND_DIR"
  exec env APP_ENV="$APP_ENV" DEV_MODE="$DEV_MODE" \
    "$BACKEND_DIR/.venv/bin/uvicorn" app.main:app \
    --host 127.0.0.1 \
    --port "$BACKEND_PORT" \
    --no-proxy-headers
) &
BACKEND_PID=$!

echo "[ProvenanceOS] Starting Vite frontend on http://localhost:$FRONTEND_PORT..."
(
  cd "$FRONTEND_DIR"
  # shellcheck disable=SC2086
  exec npm run dev -- --port "$FRONTEND_PORT" ${VITE_DEV_ARGS:-}
) &
FRONTEND_PID=$!

echo "[ProvenanceOS] Running (backend PID=$BACKEND_PID, frontend PID=$FRONTEND_PID). Press Ctrl+C to stop."

wait "$BACKEND_PID" "$FRONTEND_PID"
