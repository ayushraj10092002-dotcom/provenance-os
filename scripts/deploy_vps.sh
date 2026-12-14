#!/usr/bin/env bash
# Zero-config VPS bootstrap & deploy script for ProvenanceOS (supports raw IP HTTP or custom Domain HTTPS).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_EXAMPLE="$ROOT_DIR/.env.prod.example"
ENV_FILE="$ROOT_DIR/.env.prod"
COMPOSE_FILE="$ROOT_DIR/docker-compose.prod.yml"

SUDO=""
if [[ "$(id -u)" -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "[ERROR] Run as root or install sudo to auto-configure Docker and UFW." >&2
    exit 1
  fi
fi

detect_public_ip() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4s --max-time 4 https://ifconfig.me 2>/dev/null || true)"
    if [[ -z "$ip" ]]; then
      ip="$(curl -4s --max-time 4 https://api.ipify.org 2>/dev/null || true)"
    fi
  fi
  if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  echo "$ip" | tr -d '[:space:]'
}

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "[Deploy] No domain passed — detecting public VPS IPv4..."
  TARGET="$(detect_public_ip)"
  if [[ -z "$TARGET" ]]; then
    echo "[ERROR] Could not auto-detect server IP. Pass domain or IP explicitly: $0 <domain-or-ip>" >&2
    exit 1
  fi
fi

if [[ "$TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  SCHEME="http"
  CADDY_SITE=":80"
  LIVE_URL="http://$TARGET"
elif [[ "$TARGET" =~ ^[a-zA-Z0-9.-]+$ ]]; then
  SCHEME="https"
  CADDY_SITE="$TARGET"
  LIVE_URL="https://$TARGET"
else
  echo "[ERROR] Invalid domain or IPv4 address: $TARGET" >&2
  exit 1
fi

CORS_ORIGIN="$SCHEME://$TARGET"
echo "[Deploy] Target URL: $LIVE_URL (CADDY_SITE=$CADDY_SITE)"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "[Deploy] Docker or Docker Compose not found — installing Docker Engine cleanly..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | $SUDO sh
  elif command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update -y
    $SUDO apt-get install -y curl ca-certificates
    curl -fsSL https://get.docker.com | $SUDO sh
  else
    echo "[ERROR] Please install curl and Docker Engine manually." >&2
    exit 1
  fi
  if command -v systemctl >/dev/null 2>&1; then
    $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
  fi
fi

DOCKER_CMD="docker"
if ! docker info >/dev/null 2>&1; then
  DOCKER_CMD="$SUDO docker"
fi

if command -v ufw >/dev/null 2>&1; then
  if $SUDO ufw status 2>/dev/null | grep -qi "Status: active"; then
    echo "[Deploy] UFW firewall is active — opening ports 22, 80, and 443..."
    $SUDO ufw allow 22/tcp >/dev/null || true
    $SUDO ufw allow 80/tcp >/dev/null || true
    $SUDO ufw allow 443/tcp >/dev/null || true
  fi
fi

if [[ ! -f "$ENV_EXAMPLE" ]]; then
  echo "[ERROR] Missing template: $ENV_EXAMPLE" >&2
  exit 1
fi

generate_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex(32))"
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

PYTHON_BIN="$(command -v python3 || command -v python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  echo "[ERROR] python3 is required to write .env.prod safely." >&2
  exit 1
fi

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[Deploy] Creating $ENV_FILE from template with fresh 256-bit secrets..."
  cp "$ENV_EXAMPLE" "$ENV_FILE"
  chmod 600 "$ENV_FILE"

  JWT_VAL="$(generate_secret)"
  MASTER_VAL="$(generate_secret)"
  SIGNING_VAL="$(generate_secret)"

  "$PYTHON_BIN" - "$ENV_FILE" "$TARGET" "$CADDY_SITE" "$CORS_ORIGIN" "$JWT_VAL" "$MASTER_VAL" "$SIGNING_VAL" <<'PY'
import sys
from pathlib import Path

env_path, domain, caddy_site, cors_origin, jwt_s, master_s, sign_s = sys.argv[1:]
p = Path(env_path)
updates = {
    "DOMAIN": domain,
    "CADDY_SITE": caddy_site,
    "CORS_ORIGINS": cors_origin,
    "JWT_SECRET": jwt_s,
    "PROVENANCE_MASTER_KEY": master_s,
    "PROVENANCE_SIGNING_KEY": sign_s,
}
seen = set()
lines = []
for line in p.read_text(encoding="utf-8").splitlines():
    key = line.split("=", 1)[0] if "=" in line else None
    if key in updates:
        lines.append(f"{key}={updates[key]}")
        seen.add(key)
    else:
        lines.append(line)
for k, v in updates.items():
    if k not in seen:
        lines.append(f"{k}={v}")
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
else
  echo "[Deploy] Updating DOMAIN, CADDY_SITE, and CORS_ORIGINS in existing $ENV_FILE..."
  "$PYTHON_BIN" - "$ENV_FILE" "$TARGET" "$CADDY_SITE" "$CORS_ORIGIN" <<'PY'
import sys
from pathlib import Path

env_path, domain, caddy_site, cors_origin = sys.argv[1:]
p = Path(env_path)
updates = {
    "DOMAIN": domain,
    "CADDY_SITE": caddy_site,
    "CORS_ORIGINS": cors_origin,
}
seen = set()
lines = []
for line in p.read_text(encoding="utf-8").splitlines():
    key = line.split("=", 1)[0] if "=" in line else None
    if key in updates:
        lines.append(f"{key}={updates[key]}")
        seen.add(key)
    else:
        lines.append(line)
for k, v in updates.items():
    if k not in seen:
        lines.append(f"{k}={v}")
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
fi

echo "[Deploy] Building and launching ProvenanceOS production stack..."
$DOCKER_CMD compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --build

echo "[Deploy] Waiting for backend /health to return HTTP 200..."
READY=0
for _ in $(seq 1 45); do
  if $DOCKER_CMD compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T backend \
    python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2); raise SystemExit(0 if r.status == 200 else 1)" \
    >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "$READY" -ne 1 ]]; then
  echo "[ERROR] Backend health check timed out. Inspect logs with:" >&2
  echo "  $DOCKER_CMD compose --env-file $ENV_FILE -f $COMPOSE_FILE logs --tail=80" >&2
  exit 1
fi

echo ""
echo "================================================================="
echo "  [OK] ProvenanceOS is LIVE at: $LIVE_URL"
echo "  API Health Check: $LIVE_URL/api/health"
echo "================================================================="
