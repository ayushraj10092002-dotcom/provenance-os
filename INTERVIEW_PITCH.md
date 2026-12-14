# ProvenanceOS (v0.13) — Technical Pitch, Threat Model & Architecture Q&A

---

## 1. 60-Second Elevator Pitch

> "In the post-AI era, claiming *'a human wrote this'* or *'this dataset wasn't altered after publication'* is cheap unless it is cryptographically verifiable.
>
> **ProvenanceOS** is a dual-signed Proof-of-Human and Originality verification ledger built with FastAPI, SQLite, Ed25519 cryptography, and a React/TypeScript security console. Whenever a creator registers text, uploads a binary file, or links a parent-child revision (`human`, `ai_assisted`, or `unverified`), ProvenanceOS computes a privacy-first streaming SHA-256 fingerprint—without storing raw file blobs—and seals the block with **two independent Ed25519 signatures**: the creator's personal key (encrypted at rest via Fernet) chained into the server notary's counter-signature.
>
> Beyond minting, it ships a **Tamper Forensics X-Ray** (`broken_indices` vs. `downstream_impacted_indices`), **Selective Disclosure** proofs over segment digests, **Ed25519 Key Rotation**, **Multi-Party Co-Attestations**, a zero-dependency **Python CLI**, and a **pure-Python RFC 8032 Air-Gapped Offline Verifier** (`sdk/offline_verify.py`) that verifies exported receipts and signed audit bundles with zero server connectivity."

---

## 2. Cryptographic Threat Model & Security Guarantees

### Attacks Detected or Blocked

| Threat / Attack Vector | Mitigation & Cryptographic Defense in ProvenanceOS |
| :--- | :--- |
| **Creator Identity Spoofing** | `POST /artifacts`, `/artifacts/upload`, `/artifacts/batch-upload`, and `/{block_index}/attest` bind `creator_id` and `creator_name` strictly from verified JWT (`sub`) or SHA-256-hashed `pos_live_...` API keys (`hmac.compare_digest`), plus require the creator's private Ed25519 signature over `block_hash`. |
| **Retroactive Record / SQLite Tampering** | Each block's canonical JSON (`index`, `timestamp`, `artifact_hash`, `previous_hash`, `authoring_mode`, `creator_id`, `creator_name`, `creator_public_key`) is signed by both creator and notary keys. Altering even 1 character breaks `creator_signature`, `signature_or_digest`, and all subsequent `previous_hash` chain links (`GET /verify` Forensics X-Ray). |
| **Silent Binary File Substitution** | Uploaded files are stream-hashed (`compute_stream_sha256` with `413` size caps and path-traversal filename sanitization). Modifying 1 byte changes the SHA-256 digest, immediately returning `UNVERIFIED / MODIFIED FILE` on `POST /verify/file` and `/p/<index>`. |
| **Key Compromise / Stale Credentials** | `POST /auth/rotate-key` issues a fresh active Ed25519 keypair and marks old keys `revoked` with timestamps—blocking compromised keys from new mints/attestations while preserving historical dual-signature verification for earlier blocks. |
| **Privilege Escalation on Read-Only Tokens** | Scoped API keys enforce `require_scope("artifacts:write")` on mutation routes; read-only (`artifacts:read`) keys are rejected with `403 Forbidden`. |
| **Brute Force, `X-Forwarded-For` Spoofing & Upload DoS** | Bounded sliding-window rate limiter (`RATE_LIMIT_*_PER_MIN`, `10_000`-bucket cap) ignores `X-Forwarded-For` unless `TRUST_PROXY_HEADERS=true` (paired with Uvicorn `--no-proxy-headers`), `bcrypt` rejects >72-byte passwords with `422` (preventing 500 crashes), and `DEV_MODE` endpoints are permanently disabled (`403`) whenever `APP_ENV=production`. |

### Explicit Trust Assumptions & Scope Boundaries
- **Server Notary Key Protection:** An attacker who compromises both the SQLite database *and* the `PROVENANCE_MASTER_KEY` + `PROVENANCE_SIGNING_KEY` server secrets could rewrite history from block `#0` unless external auditors hold an exported receipt, signed audit bundle (`GET /audit/bundle`), or checkpoint hash (`SnapshotCheckpointBar`). Externalized signed bundles close this gap via `offline_verify.py`.
- **Single-Host Concurrency Model:** SQLite + in-memory rate limiting targets single-node local/SMB verification deployments; multi-replica horizontal scaling would swap SQLite for PostgreSQL advisory locks and Redis rate-limit counters.

---

## 3. Top 8 Systems & Cryptography Interview Q&As

### Q1. Why use dual signatures (Creator Ed25519 + Notary Ed25519) instead of just a server HMAC or single signature?
A single server HMAC or notary key lets a compromised server forge attribution for any user without their private key. Conversely, a standalone creator signature proves *who* signed a digest, not *when* or in what canonical sequence the ledger accepted it. In [`sign_block_with_dual_keys`](backend/app/hashing.py), the creator signs `block_hash`, and the notary signs `f"{block_hash}:{creator_sig}"`. Neither party can unilaterally forge the other's attestation, and removing or swapping `creator_signature` invalidates the notary seal too.

### Q2. Why sign `f"{block_hash}:{creator_sig}"` rather than signing `block_hash` independently with both keys?
Chaining the notary signature over the creator signature cryptographically binds the server notarization to that specific creator signature (preventing signature-malleability swaps where a third party replaces one valid signature encoding with another without invalidating the outer seal).

### Q3. How does Tamper Forensics X-Ray separate `broken_indices` from `downstream_impacted_indices`?
During `verify_chain`, each block is audited for:
1. Sequential index and `previous_hash` equality with the preceding block's `signature_or_digest` (`broken_parent_link`).
2. Creator signature validity (`creator_signature_invalid`).
3. Notary signature validity (`notary_signature_invalid`).
Only blocks failing direct checks are added to `broken_indices` with typed `findings`. Once any block `k` breaks, every subsequent block `> k` (whose `previous_hash` inherits an untrusted ancestor) is flagged in `downstream_impacted_indices` so operators see both the root point of corruption and its blast radius.

### Q4. How does Selective Disclosure (`POST /verify/redacted`) verify partial excerpts without storing or exposing redacted sections cleanly?
When minting text with redactions, ProvenanceOS stores the canonical `artifact_hash` over the complete document *plus* SHA-256 digests (`segment_hashes`) of approved `disclosed_segments` (normalized lines/paragraphs via `compute_segment_hashes`). A third party receiving only a redacted excerpt submits it with `disclosed_only: true`. The verifier rejects empty/whitespace-only inputs, hashes the submitted lines/segments, and confirms every submitted segment digest exists in the block's cryptographically signed `segment_hashes` (`PARTIAL_DISCLOSURE_VERIFIED`)—while any altered word produces `MISMATCH_OR_TAMPERED`.

### Q5. Why don't you store uploaded binary files in SQLite, and how do you still catch 1-byte tampering?
Storing arbitrary PDFs, audio/video, or datasets inside SQLite causes unbounded DB bloat and exposes confidential payload contents. Instead, `compute_stream_sha256` streams chunks in 1 MB buffers (enforcing `MAX_UPLOAD_BYTES`), computes the exact raw-byte SHA-256 digest plus sanitized metadata (`file_name`, `file_size`, `mime_type`), and discards the file stream. Because SHA-256 is collision-resistant and preimage-resistant, flipping 1 bit during `POST /verify/file` changes the hash completely (`UNVERIFIED / MODIFIED FILE`).

### Q6. How do you preserve verification of old blocks after a creator rotates their Ed25519 key (`POST /auth/rotate-key`)?
Each `LedgerBlock` stores the immutable `creator_public_key` hex that was active at mint time, and `generate_block_hash` includes `creator_public_key` inside the signed block digest itself. Rotating keys marks old `creator_keys` rows `revoked` (blocking future signing) while leaving past blocks bound to the exact historical public key—while `audit/bundle` and `/auth/me` expose full `active`/`revoked` lifecycle timestamps.

### Q7. How does `sdk/offline_verify.py` verify Ed25519 receipts and bundles air-gapped with zero third-party packages?
Standard `python3` environments often lack `cryptography`. [`offline_verify.py`](sdk/offline_verify.py) implements pure-Python RFC 8032 twisted Edwards curve decompression (`_point_decompress`), extended coordinate scalar multiplication (`_scalar_mult`), and cofactor verification (`8*s*B == 8*R + 8*k*A`) using only Python stdlib (`hashlib`, `hmac`, `json`). It auto-detects receipts vs. bundles, recomputes canonical JSON hashes (`sort_keys=True, separators=(",", ":")`), validates parent linkage, dual Ed25519 signatures, and co-attestations offline, and exits `0` or `1`.

### Q8. What subtle real-world rate-limit bypass did your security audit catch with Uvicorn and `X-Forwarded-For`?
Even after gating `X-Forwarded-For` parsing in middleware behind `TRUST_PROXY_HEADERS=false`, Uvicorn enables `--proxy-headers` (`forwarded_allow_ips='127.0.0.1'`) by default. Requests originating from `127.0.0.1` had `scope["client"]` overwritten by Uvicorn before FastAPI middleware ran, letting rotating `X-Forwarded-For` headers evade rate-limit buckets. We mitigated this by passing `--no-proxy-headers` in [`scripts/start_local.sh`](scripts/start_local.sh), E2E tests, and runbook startup commands whenever not sitting behind a trusted reverse proxy.
