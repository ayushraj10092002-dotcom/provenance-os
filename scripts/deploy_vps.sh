#!/usr/bin/env bash
# One-command VPS bootstrap & deploy helper for ProvenanceOS (Docker Compose + Caddy HTTPS).

set -euo pipefail

if [[ $# -lt 1 || -z "${1:-}" ]]; then
  echo "Usage: $0 <domain>" >&2
  echo "Example: $0 provenanceos.example.com" >&2
  exit 1
fi

DOMAIN="$1"
if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9.-]+$ ]]; then
  echo "[ERROR] Invalid domain format: $DOMAIN" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_EXAMPLE="$ROOT_DIR/.env.prod.example"
ENV_FILE="$ROOT_DIR/.env.prod"
COMPOSE_FILE="$ROOT_DIR/docker-compose.prod.yml"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/" >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "[ERROR] 'docker compose' plugin is missing. Install docker-compose-plugin first." >&2
  exit 1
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

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[Deploy] Creating $ENV_FILE from template with fresh cryptographic secrets..."
  cp "$ENV_EXAMPLE" "$ENV_FILE"
  chmod 600 "$ENV_FILE"

  JWT_VAL="$(generate_secret)"
  MASTER_VAL="$(generate_secret)"
  SIGNING_VAL="$(generate_secret)"

  python3 - "$ENV_FILE" "$DOMAIN" "$JWT_VAL" "$MASTER_VAL" "$SIGNING_VAL" <<'PY'
import sys
from pathlib import Path

env_path, domain, jwt_s, master_s, sign_s = sys.argv[1:]
p = Path(env_path)
lines = []
for line in p.read_text(encoding="utf-8").splitlines():
    if line.startswith("DOMAIN="):
        lines.append(f"DOMAIN={domain}")
    elif line.startswith("CORS_ORIGINS="):
        lines.append(f"CORS_ORIGINS=https://{domain}")
    elif line.startswith("JWT_SECRET="):
        lines.append(f"JWT_SECRET={jwt_s}")
    elif line.startswith("PROVENANCE_MASTER_KEY="):
        lines.append(f"PROVENANCE_MASTER_KEY={master_s}")
    elif line.startswith("PROVENANCE_SIGNING_KEY="):
        lines.append(f"PROVENANCE_SIGNING_KEY={sign_s}")
    else:
        lines.append(line)
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
else
  echo "[Deploy] Using existing $ENV_FILE (updating DOMAIN & CORS_ORIGINS to https://$DOMAIN)..."
  python3 - "$ENV_FILE" "$DOMAIN" <<'PY'
import sys
from pathlib import Path

env_path, domain = sys.argv[1:]
p = Path(env_path)
lines = []
for line in p.read_text(encoding="utf-8").splitlines():
    if line.startswith("DOMAIN="):
        lines.append(f"DOMAIN={domain}")
    elif line.startswith("CORS_ORIGINS="):
        lines.append(f"CORS_ORIGINS=https://{domain}")
    else:
        lines.append(line)
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
fi

echo "[Deploy] Building and launching ProvenanceOS production containers..."
docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --build

echo "[Deploy] Waiting for backend /health to report HTTP 200..."
READY=0
for _ in $(seq 1 40); do
  if docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" exec -T backend \
    python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2); raise SystemExit(0 if r.status == 200 else 1)" \
    >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "$READY" -ne 1 ]]; then
  echo "[ERROR] Backend health check did not pass within 80s. Inspect logs with:" >&2
  echo "  docker compose --env-file $ENV_FILE -f $COMPOSE_FILE logs --tail=80" >&2
  exit 1
fi

echo "[OK] ProvenanceOS production stack is live at: https://$DOMAIN"
echo "     API health endpoint: https://$DOMAIN/api/health"
