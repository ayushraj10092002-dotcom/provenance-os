# ProvenanceOS

**A cryptographic Proof-of-Human & Originality verification layer for binary files and text payloads.**

In the post-AI era, distinguishing human-authored work, AI-assisted collaboration, and unverified content requires tamper-evident cryptographic provenance. ProvenanceOS binds content and raw binary file SHA-256 fingerprints (`human`, `ai_assisted`, or `unverified`) into a persistent SQLite hash chain dual-signed with each creator's personal Ed25519 key and the ProvenanceOS server notary key—without storing heavy raw file blobs.

---

## Architecture Overview

```text
provenance-os/
├── backend/
│   ├── app/
│   │   ├── main.py       # FastAPI service, auth, file upload/verify, proof & dev endpoints
│   │   ├── auth.py       # bcrypt passwords, PyJWT tokens, pos_live_ API keys, Ed25519 identity
│   │   ├── database.py   # SQLAlchemy SQLite persistence + lightweight column migrations
│   │   ├── hashing.py    # Streaming SHA-256, Fernet key vault, dual Ed25519 sign/verify
│   │   ├── ledger.py     # Dual-signed hash-chain, lineage tracing, file verification
│   │   ├── models.py     # Pydantic v0.3 schemas
│   │   └── security.py   # Sliding-window rate limiter & HTTP security headers
│   ├── requirements.txt
│   └── .env.example
├── sdk/
│   └── provenance_cli.py # Zero-dependency Python CLI & SDK (sign / verify)
├── frontend/
│   ├── src/
│   │   ├── api/          # Typed API client (JSON + multipart FormData)
│   │   ├── components/   # ArtifactComposer, FileVerifierPanel, CertificatePage, ChainInspector, AuthPanel, SecurityVaultModal, ProofReceiptModal, VerificationBar
│   │   ├── types/        # TypeScript domain contracts
│   │   ├── utils/        # In-browser WebCrypto SHA-256 & byte formatting
│   │   └── App.tsx       # Console + /p/:index & ?proof=:index certificate routing
│   └── .env.example
└── README.md
```

---

## Quickstart

### 1. Backend (FastAPI + SQLite)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

**Backend `.env.example` options:**
- `DEV_MODE=true` — Enables authenticated `/dev/tamper` and `/dev/reset` endpoints (set `false` in production).
- `DATABASE_URL=sqlite:///./provenance.db` — SQLite persistence for `users`, `creator_keys`, `api_keys`, and `ledger_blocks`.
- `CORS_ORIGINS=http://localhost:5173` — Allowed frontend origins.
- `JWT_SECRET`, `PROVENANCE_MASTER_KEY`, `PROVENANCE_SIGNING_KEY` — Production secrets (in local dev, placeholders auto-persist random keys in `.provenance_dev_keys.json`).

### 2. Frontend (React + Vite + Tailwind CSS)

```bash
cd frontend
npm install
cp .env.example .env   # Optional: sets VITE_API_BASE_URL=http://127.0.0.1:8000
npm run dev
```

Open `http://localhost:5173` in your browser.

```bash
npm run lint    # oxlint
npm run build   # tsc -b && vite build
```

---

## Python CLI & SDK (`sdk/provenance_cli.py`)

Zero third-party dependencies (standard library `urllib`, `hashlib`, `argparse`):

```bash
# 1. Sign any binary or text file onto the ledger using an API key from Security & API Keys
python3 sdk/provenance_cli.py sign ./report.pdf \
  --api-key pos_live_your_key_here \
  --mode human \
  --title "Q4 Research Report" \
  --notes "Original camera/document export"

# 2. Publicly verify any local file (no API key needed; catches even 1 modified byte)
python3 sdk/provenance_cli.py verify ./report.pdf
```

You can also import `ProvenanceClient` directly from `sdk/provenance_cli.py` in Python scripts.

---

## Demo Walkthrough

1. **Create Identity & API Key**: Click **Sign In / Register** in the UI to provision a personal Ed25519 keypair, then open **Security & API Keys** to inspect your public key or generate a `pos_live_...` API key.
2. **Mint a File or Seed Demo**: Drag & drop any PDF, image, code file, or dataset in **Artifact Composer** (live client-side SHA-256 preview), link revisions via `parent_hash`, or click **Seed Demo**.
3. **Verify Any File Publicly**: Drop the original file into **Verify File Authenticity** (`POST /verify/file`) to see `VERIFIED` with dual-signature and lineage results—then modify **1 byte** and drop it again to see `UNVERIFIED / MODIFIED FILE`.
4. **Share Standalone Certificate**: Click **Certificate** on any block to open `/p/<index>` (or `?proof=<index>`), copy the share link, download `provenance-block-<index>-receipt.json`, or test a local file directly against that block.
5. **Simulate Tampering**: Use **Simulate Tamper** (`POST /dev/tamper` with `DEV_MODE=true`) and observe `GET /verify` and `/p/<index>` immediately flag `TAMPERING DETECTED`.

---

## API Endpoints Summary

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Service liveness check (`version: 0.3.0`). |
| `POST` | `/auth/register` | Public | Register creator, generate encrypted Ed25519 keypair, return JWT. |
| `POST` | `/auth/login` | Public | Authenticate credentials and return JWT + public key profile. |
| `GET` | `/auth/me` | JWT / API Key | Return creator profile, key fingerprint, and issued API keys. |
| `POST` | `/auth/api-keys` | JWT / API Key | Generate a scoped `pos_live_...` API key (stored as SHA-256 hash). |
| `POST` | `/artifacts` | JWT / API Key | Mint a dual-signed text/prompt block. |
| `POST` | `/artifacts/upload` | JWT / API Key | Stream-hash a binary file upload (no raw blob stored) and mint a block. |
| `POST` | `/verify/file` | Public | Verify an uploaded file's SHA-256 against the ledger and dual signatures. |
| `GET` | `/chain` | Public | Return the full ordered ledger chain and `chain_length`. |
| `GET` | `/verify` | Public | Audit sequential indices, links, and dual Ed25519 signatures. |
| `GET` | `/proof/{block_index}` | Public | Return verifiable proof receipt with lineage and signing metadata. |
| `POST` | `/dev/tamper` | `DEV_MODE` + Auth | Mutate a block field in SQLite to test tamper detection. |
| `POST` | `/dev/reset` | `DEV_MODE` + Auth | Clear `ledger_blocks` (or seed 3 demo blocks) preserving user accounts. |
