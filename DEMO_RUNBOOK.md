# ProvenanceOS Local Demo & CLI Runbook (v0.13)

Concise cheat-sheet for running ProvenanceOS locally, showcasing the cryptographic provenance console, and verifying artifacts via the zero-dependency Python CLI (`sdk/provenance_cli.py`).

---

## 1. Local Startup Commands

### One-Command Launcher (`scripts/start_local.sh`)

Start both the FastAPI backend (`DEV_MODE=true`, `--no-proxy-headers`) and Vite frontend together (`Ctrl+C` stops both cleanly):

```bash
cd provenance-os
./scripts/start_local.sh
```

### Backend (`provenance-os/backend`)

```bash
cd provenance-os/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

**Local Demo Mode** (`DEV_MODE=true` enables authenticated `/dev/tamper` & `/dev/reset` endpoints; `--no-proxy-headers` prevents `X-Forwarded-For` spoofing when running directly on localhost without a reverse proxy):

```bash
APP_ENV=development DEV_MODE=true .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers --reload
```

**Production Mode** (`APP_ENV=production` permanently locks `/dev/tamper` and `/dev/reset` to HTTP `403`, even if `DEV_MODE=true` is left in env):

```bash
APP_ENV=production DEV_MODE=false .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
```

> Configure `JWT_SECRET`, `PROVENANCE_MASTER_KEY`, `PROVENANCE_SIGNING_KEY`, and strict `CORS_ORIGINS` (never `*`) before exposing outside localhost.

---

### Frontend (`provenance-os/frontend`)

```bash
cd provenance-os/frontend
npm install
npm run dev      # http://localhost:5173
```

Validation checks:

```bash
npm run lint     # oxlint
npm run build    # TypeScript check (tsc -b) + Vite production bundle
```

---

## 2. Python CLI & SDK Cheat-Sheet (`sdk/provenance_cli.py`)

Uses Python stdlib only (`urllib`, `hashlib`, `argparse`). Set `PROVENANCE_API_URL` (default `http://127.0.0.1:8000`) or `PROVENANCE_API_KEY` (`pos_live_...`), or pass `--url` / `--api-key`. All commands support `--json`.

1. **Sign a single file (`POST /artifacts/upload`):**
   ```bash
   python3 sdk/provenance_cli.py sign ./report.pdf \
     --api-key pos_live_... \
     --mode human \
     --title "Q4 Transparency Audit" \
     --notes "Reviewed locally"
   ```

2. **Batch-sign multiple files (`POST /artifacts/batch-upload`):**
   ```bash
   python3 sdk/provenance_cli.py batch-sign ./chapter1.md ./figure1.png \
     --api-key pos_live_... \
     --mode ai_assisted \
     --title-prefix "Release v0.10"
   ```

3. **Verify a local file (`POST /verify/file`):**
   ```bash
   python3 sdk/provenance_cli.py verify ./report.pdf
   python3 sdk/provenance_cli.py verify ./report.pdf --block-index 1
   ```
   Exits `0` if authentic, `1` if unverified or modified by even 1 byte.

4. **Verify an exported single-block receipt (`POST /verify/receipt`):**
   ```bash
   python3 sdk/provenance_cli.py verify-receipt ./provenance-block-1-receipt.json
   ```
   Exits `0` on `RECEIPT_VERIFIED`, `1` on mismatch/tampering.

5. **Verify an exported signed Chain Audit Bundle (`POST /verify/bundle`):**
   ```bash
   python3 sdk/provenance_cli.py verify-bundle ./provenanceos-audit-bundle.json
   ```
   Exits `0` on `BUNDLE_VERIFIED`, `1` on SHA-256 or Ed25519 notary seal mismatch.

6. **Air-Gapped Offline Verification (`sdk/offline_verify.py` — zero server needed):**
   ```bash
   python3 sdk/offline_verify.py ./provenance-block-1-receipt.json
   python3 sdk/offline_verify.py ./provenanceos-audit-bundle.json --json
   ```
   Auto-detects receipts vs. bundles, verifies canonical hashes, parent hash-chain links, and Ed25519 dual signatures purely offline, exiting `0` when authentic or `1` on any tampering/mismatch.

---

## 3. SQLite Ledger Backup & Integrity Check Commands

Always inspect or snapshot `provenance-os/backend/provenance.db` safely without corrupting active writes:

```bash
# Run built-in SQLite integrity check
sqlite3 provenance-os/backend/provenance.db "PRAGMA integrity_check;"

# Create a consistent hot backup using SQLite's online .backup command
sqlite3 provenance-os/backend/provenance.db ".backup '/tmp/provenance_backup.db'"
sqlite3 /tmp/provenance_backup.db "PRAGMA integrity_check;"

# Safe restore (stop uvicorn first!)
cp /tmp/provenance_backup.db provenance-os/backend/provenance.db
```

---

## 4. 3-Minute Live Demo Walkthrough

1. **Authenticate & Seed Demo Chain (0:00–0:45)**
   - Open `http://localhost:5173`, click **Sign In / Register**, and create a creator account (auto-mints an encrypted Ed25519 keypair).
   - Click **Reset / Seed Demo** (`POST /dev/reset` with `{"seed_demo": true}`) to populate 3 dual-signed demo blocks (`#0` Human root -> `#1` AI-assisted revision -> `#2` Human final edit).
   - In the top **Snapshot** bar, click **Save Checkpoint** to anchor baseline metrics (`chain_length=3`, `active_keys`, `is_valid=true`).

2. **Inspect Lineage, Diffs & Receipts (0:45–1:45)**
   - Click nodes in the **Interactive Lineage Graph** (`ChainInspector`) and review the **Parent Lineage Link & Metadata Diff** panel alongside text revision diffs on linked child blocks.
   - Click **Proof JSON** or **Certificate** (`/p/1`) on Block `#1` and optionally co-sign via **Co-Sign / Attest Block**.
   - Open **Audit Log & Bundle** and download the signed bundle, then verify exported files in **Verify Receipt / Bundle** or via `verify-receipt` / `verify-bundle` in the CLI (`exit 0`).

3. **Forensics X-Ray Tamper Drill & Recovery (1:45–3:00)**
   - In the **Verification & Forensics Bar**, use **Simulate Tamper** (`POST /dev/tamper`) to overwrite `creator_name` on Block `#0`.
   - Click **Verify Chain** (`GET /verify`): Block `#0` highlights in crimson (`broken_indices: [0]`) while Blocks `#1` and `#2` highlight in amber (`downstream_impacted_indices: [1, 2]`), and the **Snapshot Diff** pill flags `Integrity Shift vs Checkpoint`.
   - Click **Reset / Seed Demo** (`POST /dev/reset` with `{"seed_demo": true}`) to restore a verified baseline (`is_valid: true`).

---

## 5. Automated Security & E2E Test Suite

Run the complete local verification suite (isolated temporary SQLite DBs; safe to run repeatedly):

```bash
cd provenance-os/backend
.venv/bin/python -m unittest discover -s tests -v
```
