#!/usr/bin/env bash
# Safely snapshot ProvenanceOS SQLite ledger (/var/data/provenance.db or local DB)
# using Python's sqlite3 online backup API + integrity_check into a compressed archive.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-$ROOT_DIR/backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK_DIR="$(mktemp -d)"
ARCHIVE_PATH="$BACKUP_DIR/provenance-backup-$TIMESTAMP.tar.gz"
COMPOSE_FILE="$ROOT_DIR/docker-compose.prod.yml"

cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$BACKUP_DIR"

SNAPSHOT_DB="$WORK_DIR/provenance-$TIMESTAMP.db"

if [[ "${1:-}" != "--local" ]] && command -v docker >/dev/null 2>&1; then
  BACKEND_CID="$(docker compose -f "$COMPOSE_FILE" ps -q backend 2>/dev/null || true)"
else
  BACKEND_CID=""
fi

if [[ -n "$BACKEND_CID" ]]; then
  echo "[Backup] Creating online SQLite backup from running backend container ($BACKEND_CID)..."
  docker compose -f "$COMPOSE_FILE" exec -T backend python - <<'PY' > "$SNAPSHOT_DB"
import sqlite3, sys, tempfile
from pathlib import Path

src_path = Path("/var/data/provenance.db")
if not src_path.is_file():
    raise SystemExit("Database file not found at /var/data/provenance.db")

with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
    with sqlite3.connect(src_path) as src, sqlite3.connect(tmp.name) as dst:
        src.backup(dst)
        check = dst.execute("PRAGMA integrity_check;").fetchone()
        if not check or check[0] != "ok":
            raise SystemExit(f"SQLite integrity_check failed: {check}")
    sys.stdout.buffer.write(Path(tmp.name).read_bytes())
PY
else
  LOCAL_DATA_DIR="${PROVENANCE_DATA_DIR:-$ROOT_DIR/backend}"
  LOCAL_DB="$LOCAL_DATA_DIR/provenance.db"
  if [[ ! -f "$LOCAL_DB" ]]; then
    echo "[ERROR] No running backend container and no local DB found at $LOCAL_DB" >&2
    exit 1
  fi
  PYTHON_BIN="python3"
  if [[ -x "$ROOT_DIR/backend/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT_DIR/backend/.venv/bin/python"
  fi
  echo "[Backup] Creating online SQLite backup from local file ($LOCAL_DB)..."
  "$PYTHON_BIN" - "$LOCAL_DB" "$SNAPSHOT_DB" <<'PY'
import sqlite3, sys

src_path, dst_path = sys.argv[1], sys.argv[2]
with sqlite3.connect(src_path) as src, sqlite3.connect(dst_path) as dst:
    src.backup(dst)
    check = dst.execute("PRAGMA integrity_check;").fetchone()
    if not check or check[0] != "ok":
        raise SystemExit(f"SQLite integrity_check failed: {check}")
PY
fi

tar -czf "$ARCHIVE_PATH" -C "$WORK_DIR" "provenance-$TIMESTAMP.db"
chmod 600 "$ARCHIVE_PATH"
echo "[OK] Verified backup archive created: $ARCHIVE_PATH"
