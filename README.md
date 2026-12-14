# ProvenanceOS (v0.13)

**Cryptographic Proof-of-Human & Originality Verification Ledger for binary files and text payloads.**

ProvenanceOS binds authoring provenance (`human`, `ai_assisted`, or `unverified`) and deterministic SHA-256 fingerprints into a persistent SQLite hash chain dual-signed with each creator's personal Ed25519 key and the ProvenanceOS server notary key—without storing heavy raw binary blobs. Reviewers and third-party auditors can verify receipts, files, selective disclosures, and signed audit bundles live via the web console/CLI or completely offline with zero server connectivity.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React + Vite Console<br/>(v0.13 Editorial Security UI)"] -->|"HTTPS / JSON + Multipart"| API["FastAPI Gateway<br/>main.py + security.py"]
    CLI["Python CLI / SDK<br/>sdk/provenance_cli.py"] -->|"X-API-Key (pos_live_...)<br/>or Public Verify"| API

    subgraph Backend ["ProvenanceOS Backend (backend/app/)"]
        API --> AUTH["Identity & Scoped Auth<br/>auth.py (JWT, bcrypt, API Keys)"]
        API --> LEDGER["Hash-Chain Ledger & Forensics X-Ray<br/>ledger.py"]
        API --> CRYPTO["Streaming SHA-256 & Dual Ed25519<br/>hashing.py (Fernet Key Vault)"]
        API --> AUDIT["Audit Log & Signed Bundle Engine<br/>audit.py"]
        LEDGER --> DB[("SQLite Ledger (provenance.db)<br/>users · creator_keys · api_keys<br/>ledger_blocks · block_attestations · audit_logs")]
        AUDIT --> DB
    end

    LEDGER -->|"GET /proof/{index}"| RECEIPT["Proof Receipt JSON"]
    AUDIT -->|"GET /audit/bundle"| BUNDLE["Signed Audit Bundle JSON"]
    RECEIPT --> OFFLINE["Air-Gapped Verifier<br/>sdk/offline_verify.py<br/>(Pure RFC 8032 Ed25519, Zero Server)"]
    BUNDLE --> OFFLINE
```

---

## Repository Layout

```text
provenance-os/
├── backend/
│   ├── app/
│   │   ├── main.py         # Hardened FastAPI routes (auth, artifacts, batch, verify, audit, dev guards)
│   │   ├── auth.py         # bcrypt (<=72B guard), PyJWT, scoped pos_live_ API keys, Ed25519 key rotation
│   │   ├── database.py     # SQLAlchemy SQLite schema & lightweight migrations
│   │   ├── hashing.py      # Bounded streaming SHA-256, Fernet key vault, dual Ed25519 sign/verify
│   │   ├── ledger.py       # Dual-signed hash chain, Forensics X-Ray, lineage, co-attestations, redacted verify
│   │   ├── audit.py        # Security audit event log, signed Audit Bundle export & /verify/bundle
│   │   ├── models.py       # Bounded Pydantic v2 request/response contracts
│   │   └── security.py     # Bounded sliding-window rate limiter, proxy-header gate & security headers
│   ├── tests/
│   │   └── test_provenance_e2e.py  # Isolated E2E security, forensics, lineage & offline verifier tests
│   ├── requirements.txt
│   └── .env.example
├── sdk/
│   ├── provenance_cli.py   # Zero-dependency CLI/SDK (sign, batch-sign, verify, verify-receipt, verify-bundle)
│   └── offline_verify.py   # Zero-server pure-Python Ed25519 verifier for receipts & audit bundles
├── scripts/
│   └── start_local.sh      # One-command local launcher (FastAPI + Vite with clean SIGINT/SIGTERM trap)
├── frontend/               # React + TypeScript + Tailwind v0.13 Editorial Security Console
├── DEMO_RUNBOOK.md         # Local demo walkthrough, CLI cheat-sheet & SQLite backup/restore commands
└── README.md
```

---

## Core Capabilities

- **Dual Ed25519 Signatures & Per-Creator Vault:** Every account mints a dedicated Ed25519 keypair encrypted at rest with Fernet (`PROVENANCE_MASTER_KEY`). Each block carries both the creator's signature (`creator_signature`) and the ProvenanceOS server notary counter-signature (`signature_or_digest`).
- **Tamper Forensics X-Ray:** `GET /verify` and `GET /proof/{block_index}` return a structured `forensics` report identifying exact compromised indices (`broken_indices`), downstream chain breakage (`downstream_impacted_indices`), and per-block `findings` (`hash_mismatch`, `creator_signature_invalid`, `notary_signature_invalid`, `broken_parent_link`).
- **Selective Disclosure & Redacted Proofs:** Creators can attach `disclosed_segments`, `redacted_sections`, and `redaction_note` to text artifacts. `POST /verify/redacted` verifies either full canonical text (`FULL_MATCH`) or disclosed excerpts against stored segment digests (`PARTIAL_DISCLOSURE_VERIFIED`).
- **Ed25519 Key Rotation Lifecycle:** `POST /auth/rotate-key` mints a fresh active Ed25519 keypair while marking prior keys `revoked`, preserving historical signature auditability for older blocks.
- **Multi-Party Co-Attestation:** Authenticated reviewers, co-authors, and notary witnesses counter-sign existing blocks via `POST /artifacts/{block_index}/attest` (`reviewer`, `co_author`, `notary_witness`).
- **Batch File Provenance (Privacy-First):** `POST /artifacts/upload` and `POST /artifacts/batch-upload` compute bounded streaming SHA-256 digests without retaining raw file blobs in storage, enabling 1-byte tamper detection via `POST /verify/file`.
- **Parent-Child Lineage & Metadata Diffs:** Interactive lineage graph, collapsible word/line diffs for text revisions, and side-by-side parent metadata diffs across `authoring_mode`, creator identity, payload metadata, notes/redaction policies, and hash links.
- **Snapshot Checkpoint Diff & Audit Bundles:** Save local baseline checkpoints in `SnapshotCheckpointBar` to inspect real-time deltas against `GET /snapshot`, export tamper-evident signed audit bundles (`GET /audit/bundle`), and verify receipts/bundles via UI, CLI, or `POST /verify/receipt` and `POST /verify/bundle`.
- **Security Hardening Controls:** UTF-8 72-byte `bcrypt` validation, constant-time `pos_live_...` API key verification with `artifacts:write` / `artifacts:read` scope enforcement, wildcard-filtered CORS, bounded sliding-window rate limiting (`TRUST_PROXY_HEADERS=false` default + `--no-proxy-headers`), `APP_ENV=production` permanent lockdown on `/dev/*`, filename traversal sanitization, bounded upload sizes (`413`), and CSP/frame/content security headers.

---

## Quickstart

### One-Command Local Launch

```bash
cd provenance-os
./scripts/start_local.sh
```

Starts FastAPI on `http://127.0.0.1:8000` (`DEV_MODE=true`, `--no-proxy-headers`) and Vite on `http://localhost:5173`, cleanly stopping both on `Ctrl+C`. See [`DEMO_RUNBOOK.md`](./DEMO_RUNBOOK.md) for manual setup, production mode (`APP_ENV=production DEV_MODE=false`), and SQLite backup/restore commands.

### Frontend Checks

```bash
cd provenance-os/frontend
npm run lint    # oxlint
npm run build   # tsc -b && vite build
```

---

## Self-Hosted VPS Production Deployment (Docker Compose + Caddy HTTPS)

Deploy ProvenanceOS on any Linux VPS behind automatic Let's Encrypt HTTPS with zero CORS friction (`VITE_API_BASE_URL=/api` routed cleanly via [`Caddyfile`](./Caddyfile) and [`docker-compose.prod.yml`](./docker-compose.prod.yml)):

1. **Configure DNS:** Point an `A` (and optional `AAAA`) record for your domain (e.g. `provenance.example.com`) to your VPS public IP and open ports `80` and `443`.
2. **Prepare Production Secrets:**
   ```bash
   cd provenance-os
   cp .env.prod.example .env.prod
   # Edit .env.prod: set DOMAIN, CORS_ORIGINS=https://provenance.example.com,
   # and generate 48-byte secrets via `openssl rand -base64 48`
   ```
3. **Launch Stack:**
   ```bash
   docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build
   ```
   - `backend` runs non-root on port `8000` (`APP_ENV=production`, `DEV_MODE=false`) with SQLite and key vault persisted in Docker volume `provenance_data:/var/data` (`PROVENANCE_DATA_DIR=/var/data`).
   - `frontend` serves the compiled Vite SPA bundle via Nginx (`try_files` handles `/p/:index` certificate deep links cleanly).
   - `caddy` terminates TLS on `443`, strips `/api` to `backend:8000`, forwards `X-Forwarded-For` (`TRUST_PROXY_HEADERS=true`), and enforces strict security headers.
4. **Hot SQLite Backups (`scripts/backup_ledger.sh`):**
   ```bash
   # Online sqlite3.backup + PRAGMA integrity_check -> backups/provenance-backup-<UTC>.tar.gz
   ./scripts/backup_ledger.sh
   ```

---

## Python CLI & Air-Gapped Offline Verifier

Both scripts require only Python's standard library (zero third-party runtime dependencies).

```bash
# Sign a single file onto the ledger (authenticated with a scoped pos_live_... key)
python3 sdk/provenance_cli.py sign ./report.pdf \
  --api-key pos_live_your_key_here \
  --mode human \
  --title "Q4 Audit Report"

# Batch-sign multiple files sequentially
python3 sdk/provenance_cli.py batch-sign ./chapter1.md ./diagram.png \
  --api-key pos_live_your_key_here \
  --mode ai_assisted

# Publicly verify a local file, exported proof receipt, or signed audit bundle (online)
python3 sdk/provenance_cli.py verify ./report.pdf
python3 sdk/provenance_cli.py verify-receipt ./provenance-block-1-receipt.json
python3 sdk/provenance_cli.py verify-bundle ./provenanceos-audit-bundle.json

# Verify exported receipts or audit bundles completely offline (zero server calls)
python3 sdk/offline_verify.py ./provenance-block-1-receipt.json
python3 sdk/offline_verify.py ./provenanceos-audit-bundle.json --json
```

---

## Automated Security & E2E Test Suite

Run the full isolated test suite (uses temporary SQLite databases without modifying local `provenance.db`):

```bash
cd provenance-os/backend
.venv/bin/python -m unittest discover -s tests -v
```

---

## API Endpoints Summary

| Method | Endpoint | Auth / Guard | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Service health check. |
| `POST` | `/auth/register` | Public (Rate-limited) | Register creator, generate encrypted Ed25519 keypair, issue JWT. |
| `POST` | `/auth/login` | Public (Rate-limited) | Verify credentials and issue JWT + public key profile. |
| `GET` | `/auth/me` | JWT / API Key | Return creator profile, key history, and API key metadata. |
| `POST` | `/auth/api-keys` | JWT / API Key | Issue a scoped `pos_live_...` API key (stored as SHA-256 digest). |
| `POST` | `/auth/rotate-key` | JWT / API Key | Rotate active Ed25519 keypair and mark previous key `revoked`. |
| `POST` | `/artifacts` | `artifacts:write` | Mint a dual-signed text block (supports selective disclosure metadata). |
| `POST` | `/artifacts/upload` | `artifacts:write` | Stream-hash a binary file upload (`413` cap) and mint a block. |
| `POST` | `/artifacts/batch-upload` | `artifacts:write` | Stream-hash and sequentially mint a batch of files. |
| `POST` | `/artifacts/{block_index}/attest` | `artifacts:write` | Counter-sign an existing block as `reviewer`, `co_author`, or `notary_witness`. |
| `GET` | `/chain` | Public | Return ordered `LedgerBlock` chain and `chain_length`. |
| `GET` | `/verify` | Public | Verify chain links, dual signatures, and return Forensics X-Ray findings. |
| `GET` | `/snapshot` | Public | Compact ledger summary (counts, authoring breakdown, key state, forensics). |
| `GET` | `/proof/{block_index}` | Public | Self-contained proof receipt with lineage, dual-sig status, and metadata. |
| `POST` | `/verify/file` | Public (Rate-limited) | Verify an uploaded file's SHA-256 against the live ledger. |
| `POST` | `/verify/redacted` | Public (Rate-limited) | Verify full text or selectively disclosed segments against a block. |
| `POST` | `/verify/receipt` | Public (Rate-limited) | Verify an exported proof receipt JSON against live keys and chain state. |
| `POST` | `/verify/bundle` | Public (Rate-limited) | Verify canonical `bundle_sha256` and Ed25519 notary seal of an audit bundle. |
| `GET` | `/audit` | Public | Paginated read-only security and ledger event log. |
| `GET` | `/audit/bundle` | Public | Export SHA-256 + Ed25519 signed Chain Audit Bundle JSON. |
| `POST` | `/dev/tamper` | `DEV_MODE=true` + Auth | Simulate SQLite field tampering for forensics testing (`403` in production). |
| `POST` | `/dev/reset` | `DEV_MODE=true` + Auth | Clear chain (`{"seed_demo": false}`) or re-seed 3 demo blocks (`{"seed_demo": true}`). |
