"""FastAPI entrypoint for ProvenanceOS v0.5 with key rotation, audit logs, and bundle export."""

import os
import re
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from dotenv import load_dotenv
from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Path, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

load_dotenv()

from .audit import (  # noqa: E402
    build_signed_audit_bundle,
    list_audit_events,
    record_audit_event,
    verify_audit_bundle,
)
from .auth import (  # noqa: E402
    authenticate_creator,
    build_user_me,
    create_api_key_for_user,
    get_current_user,
    register_creator,
    require_scope,
    rotate_creator_key,
)
from .database import UserRecord, get_db, init_db  # noqa: E402
from .hashing import DEFAULT_MAX_UPLOAD_BYTES, PayloadTooLargeError, compute_stream_sha256  # noqa: E402
from .ledger import ProvenanceLedger  # noqa: E402
from .models import (  # noqa: E402
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ArtifactCreateRequest,
    AttestationCreateRequest,
    AuditBundleResponse,
    AuditLogListResponse,
    AuthResponse,
    AuthoringMode,
    BatchUploadResponse,
    BlockAttestation,
    BundleVerifyRequest,
    BundleVerifyResponse,
    ChainResponse,
    FileVerificationResponse,
    KeyRotateResponse,
    LedgerBlock,
    LedgerSnapshotResponse,
    ProvenanceProofReceipt,
    ReceiptVerifyRequest,
    ReceiptVerifyResponse,
    RedactedVerifyRequest,
    RedactedVerifyResponse,
    ResetRequest,
    ResetResponse,
    TamperRequest,
    UserLoginRequest,
    UserMeResponse,
    UserRegisterRequest,
    VerificationResponse,
)
from .security import SecurityAndRateLimitMiddleware  # noqa: E402


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ensure SQLite schema is initialized before serving requests."""
    init_db()
    yield


init_db()

app = FastAPI(
    title="ProvenanceOS",
    description="Cryptographic Proof-of-Human & Originality verification layer (v0.8).",
    version="0.8.0",
    lifespan=lifespan,
)

# Inner middleware applies rate limits and security headers; outer middleware handles strict CORS.
app.add_middleware(SecurityAndRateLimitMiddleware)

raw_origins = os.getenv("CORS_ORIGINS", "http://localhost:5173")
allowed_origins = [
    origin.strip()
    for origin in raw_origins.split(",")
    if origin.strip() and origin.strip() != "*"
]
if not allowed_origins:
    allowed_origins = ["http://localhost:5173"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

ledger = ProvenanceLedger()


def _max_upload_bytes() -> int:
    raw = os.getenv("MAX_UPLOAD_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES)).strip()
    try:
        return max(1024, int(raw))
    except ValueError:
        return DEFAULT_MAX_UPLOAD_BYTES


def _max_batch_files() -> int:
    raw = os.getenv("MAX_BATCH_FILES", "25").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 25


def _max_batch_total_bytes() -> int:
    raw = os.getenv("MAX_BATCH_TOTAL_BYTES", str(50 * 1024 * 1024)).strip()
    try:
        return max(1024, int(raw))
    except ValueError:
        return 50 * 1024 * 1024


def _sanitize_filename(raw_name: Optional[str], fallback: str = "artifact.bin") -> str:
    """Strip path traversal separators, control characters, and overlong segments."""
    leaf = (raw_name or "").replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", leaf).strip()
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:180]


def _require_dev_mode() -> None:
    """Guard development-only mutation endpoints behind DEV_MODE=true and non-production env."""
    if os.getenv("APP_ENV", "development").strip().lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dev endpoints are permanently disabled when APP_ENV=production.",
        )
    if os.getenv("DEV_MODE", "false").strip().lower() != "true":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dev endpoints are disabled. Set DEV_MODE=true to enable.",
        )


@app.get("/health", tags=["system"])
def health_check() -> dict[str, str]:
    """Return service liveness status."""
    return {"status": "ok", "service": "ProvenanceOS", "version": "0.8.0"}


@app.post(
    "/auth/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["auth"],
)
def auth_register(
    payload: UserRegisterRequest, db: Session = Depends(get_db)
) -> AuthResponse:
    """Register a creator account, provision a unique Ed25519 keypair, and issue a JWT."""
    return register_creator(db, payload)


@app.post("/auth/login", response_model=AuthResponse, tags=["auth"])
def auth_login(payload: UserLoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """Authenticate creator credentials and return a JWT access token + public key profile."""
    return authenticate_creator(db, payload)


@app.get("/auth/me", response_model=UserMeResponse, tags=["auth"])
def auth_me(
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserMeResponse:
    """Return authenticated creator profile, key history, and issued API keys."""
    return build_user_me(db, current_user)


@app.post(
    "/auth/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["auth"],
)
def auth_create_api_key(
    payload: Optional[ApiKeyCreateRequest] = Body(default=None),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApiKeyCreateResponse:
    """Generate a scoped pos_live_... API key stored as a SHA-256 hash in SQLite."""
    req = payload or ApiKeyCreateRequest()
    return create_api_key_for_user(db, current_user, req)


@app.post("/auth/rotate-key", response_model=KeyRotateResponse, tags=["auth"])
def auth_rotate_key(
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> KeyRotateResponse:
    """Rotate creator Ed25519 keypair, marking prior key revoked while keeping historical proofs valid."""
    return rotate_creator_key(db, current_user)


@app.post(
    "/artifacts",
    response_model=LedgerBlock,
    status_code=status.HTTP_201_CREATED,
    tags=["ledger"],
)
def create_artifact(
    payload: ArtifactCreateRequest,
    current_user: UserRecord = Depends(require_scope("artifacts:write")),
    db: Session = Depends(get_db),
) -> LedgerBlock:
    """Register a text artifact bound to the authenticated creator and dual-sign the block."""
    try:
        block = ledger.append_artifact(db, payload, creator=current_user)
        record_audit_event(
            db,
            action="artifact_minted",
            outcome="success",
            actor_email=current_user.email,
            metadata={
                "block_index": block.index,
                "artifact_type": "text",
                "authoring_mode": block.authoring_mode,
                "artifact_hash": block.artifact_hash,
            },
        )
        return block
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.post(
    "/artifacts/upload",
    response_model=LedgerBlock,
    status_code=status.HTTP_201_CREATED,
    tags=["ledger"],
)
def upload_file_artifact(
    file: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    authoring_mode: AuthoringMode = Form(...),
    parent_hash: Optional[str] = Form(default=None),
    notes: Optional[str] = Form(default=None),
    current_user: UserRecord = Depends(require_scope("artifacts:write")),
    db: Session = Depends(get_db),
) -> LedgerBlock:
    """Stream-hash a binary file upload (no raw blob stored) and mint a dual-signed block."""
    try:
        file_hash, file_size = compute_stream_sha256(file.file, max_bytes=_max_upload_bytes())
    except PayloadTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc
    safe_name = _sanitize_filename(file.filename, fallback="artifact.bin")
    mime_type = file.content_type or "application/octet-stream"
    resolved_title = title.strip() if title and title.strip() else safe_name

    try:
        block = ledger.append_file_artifact(
            db=db,
            creator=current_user,
            title=resolved_title,
            authoring_mode=authoring_mode,
            file_hash=file_hash,
            file_name=safe_name,
            file_size=file_size,
            mime_type=mime_type,
            parent_hash=parent_hash,
            notes=notes,
        )
        record_audit_event(
            db,
            action="artifact_minted",
            outcome="success",
            actor_email=current_user.email,
            metadata={
                "block_index": block.index,
                "artifact_type": "file",
                "file_name": safe_name,
                "file_size": file_size,
                "authoring_mode": block.authoring_mode,
            },
        )
        return block
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.post(
    "/artifacts/batch-upload",
    response_model=BatchUploadResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["ledger"],
)
def batch_upload_file_artifacts(
    files: list[UploadFile] = File(...),
    authoring_mode: AuthoringMode = Form(default="human"),
    title_prefix: Optional[str] = Form(default=None),
    notes: Optional[str] = Form(default=None),
    current_user: UserRecord = Depends(require_scope("artifacts:write")),
    db: Session = Depends(get_db),
) -> BatchUploadResponse:
    """Stream-hash multiple binary files and mint sequential dual-signed blocks."""
    if not files:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one file is required for batch upload.",
        )

    max_files = _max_batch_files()
    if len(files) > max_files:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch upload exceeds maximum of {max_files} files.",
        )

    batch_id = f"batch_{uuid.uuid4().hex[:12]}"
    clean_prefix = title_prefix.strip() if title_prefix and title_prefix.strip() else None
    minted_blocks: list[LedgerBlock] = []
    total_bytes = 0
    max_file_bytes = _max_upload_bytes()
    max_batch_bytes = _max_batch_total_bytes()

    try:
        for upload in files:
            file_hash, file_size = compute_stream_sha256(upload.file, max_bytes=max_file_bytes)
            if total_bytes + file_size > max_batch_bytes:
                raise PayloadTooLargeError(
                    f"Batch total payload exceeds maximum allowed size of {max_batch_bytes} bytes."
                )
            safe_name = _sanitize_filename(upload.filename, fallback="artifact.bin")
            mime_type = upload.content_type or "application/octet-stream"
            resolved_title = f"{clean_prefix} — {safe_name}" if clean_prefix else safe_name
            block = ledger.append_file_artifact(
                db=db,
                creator=current_user,
                title=resolved_title,
                authoring_mode=authoring_mode,
                file_hash=file_hash,
                file_name=safe_name,
                file_size=file_size,
                mime_type=mime_type,
                parent_hash=None,
                notes=notes,
            )
            minted_blocks.append(block)
            total_bytes += file_size
    except PayloadTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record_audit_event(
        db,
        action="batch_artifacts_minted",
        outcome="success",
        actor_email=current_user.email,
        metadata={
            "batch_id": batch_id,
            "count": len(minted_blocks),
            "total_bytes": total_bytes,
            "authoring_mode": authoring_mode,
            "block_indices": [b.index for b in minted_blocks],
        },
    )

    return BatchUploadResponse(
        batch_id=batch_id,
        count=len(minted_blocks),
        total_bytes=total_bytes,
        blocks=minted_blocks,
    )


@app.post(
    "/artifacts/{block_index}/attest",
    response_model=BlockAttestation,
    status_code=status.HTTP_201_CREATED,
    tags=["ledger"],
)
def attest_artifact_block(
    block_index: int = Path(..., ge=0),
    payload: Optional[AttestationCreateRequest] = Body(default=None),
    current_user: UserRecord = Depends(require_scope("artifacts:write")),
    db: Session = Depends(get_db),
) -> BlockAttestation:
    """Co-sign an existing block with the authenticated attester's active Ed25519 key."""
    req = payload or AttestationCreateRequest()
    try:
        attestation = ledger.attest_block(
            db=db,
            block_index=block_index,
            request=req,
            attester=current_user,
        )
        record_audit_event(
            db,
            action="block_attested",
            outcome="success",
            actor_email=current_user.email,
            metadata={
                "block_index": block_index,
                "attestation_role": attestation.attestation_role,
                "attester_name": attestation.attester_name,
            },
        )
        return attestation
    except IndexError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.post("/verify/file", response_model=FileVerificationResponse, tags=["ledger"])
def verify_uploaded_file(
    file: UploadFile = File(...),
    block_index: Optional[int] = Form(default=None),
    db: Session = Depends(get_db),
) -> FileVerificationResponse:
    """Publicly verify whether an uploaded file matches an authentic dual-signed block."""
    if block_index is not None and block_index < 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="block_index must be greater than or equal to 0.",
        )
    try:
        computed_hash, file_size = compute_stream_sha256(file.file, max_bytes=_max_upload_bytes())
    except PayloadTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc
    safe_name = _sanitize_filename(file.filename, fallback="uploaded_file")
    result = ledger.verify_file(
        db=db,
        computed_file_hash=computed_hash,
        file_name=safe_name,
        file_size=file_size,
        block_index=block_index,
    )
    record_audit_event(
        db,
        action="file_verified",
        outcome="verified" if result.verified else "unverified",
        actor_email="public",
        metadata={
            "file_name": safe_name,
            "file_size": file_size,
            "matched_block_index": result.matched_block.index if result.matched_block else None,
        },
    )
    return result


@app.post("/verify/redacted", response_model=RedactedVerifyResponse, tags=["ledger"])
def verify_redacted_text(
    payload: RedactedVerifyRequest,
    db: Session = Depends(get_db),
) -> RedactedVerifyResponse:
    """Publicly verify full text or selectively disclosed segments against a ledger block."""
    result = ledger.verify_redacted(db=db, request=payload)
    record_audit_event(
        db,
        action="redacted_verified",
        outcome=result.status.lower(),
        actor_email="public",
        metadata={
            "block_index": result.block_index,
            "disclosed_only": payload.disclosed_only,
            "matched_segments": result.matched_segments_count,
        },
    )
    return result


@app.post("/verify/receipt", response_model=ReceiptVerifyResponse, tags=["ledger"])
def verify_proof_receipt(
    payload: ReceiptVerifyRequest,
    db: Session = Depends(get_db),
) -> ReceiptVerifyResponse:
    """Publicly verify an exported proof receipt JSON against Ed25519 keys and live ledger."""
    result = ledger.verify_receipt(db=db, request=payload)
    record_audit_event(
        db,
        action="receipt_verified",
        outcome="verified" if result.verified else "mismatch_or_tampered",
        actor_email="public",
        metadata={
            "block_index": result.block_index,
            "matches_live_ledger": result.matches_live_ledger,
            "mismatch_count": len(result.mismatches),
        },
    )
    return result


@app.post("/verify/bundle", response_model=BundleVerifyResponse, tags=["audit"])
def verify_signed_audit_bundle(
    payload: BundleVerifyRequest,
    db: Session = Depends(get_db),
) -> BundleVerifyResponse:
    """Publicly verify an exported Chain Audit Bundle JSON (SHA-256 + Ed25519 notary seal)."""
    result = verify_audit_bundle(payload)
    record_audit_event(
        db,
        action="bundle_verified",
        outcome="verified" if result.verified else "mismatch_or_tampered",
        actor_email="public",
        metadata={
            "chain_length": result.chain_length,
            "bundle_sha256_valid": result.bundle_sha256_valid,
            "notary_signature_valid": result.notary_signature_valid,
            "mismatch_count": len(result.mismatches),
        },
    )
    return result


@app.get("/chain", response_model=ChainResponse, tags=["ledger"])
def get_chain(db: Session = Depends(get_db)) -> ChainResponse:
    """Publicly return all blocks in the provenance ledger along with chain length."""
    blocks = ledger.get_blocks(db)
    return ChainResponse(chain_length=len(blocks), blocks=blocks)


@app.get("/verify", response_model=VerificationResponse, tags=["ledger"])
def verify_chain(db: Session = Depends(get_db)) -> VerificationResponse:
    """Publicly audit the full provenance chain for links and dual-signature integrity."""
    return ledger.verify_chain(db)


@app.get("/snapshot", response_model=LedgerSnapshotResponse, tags=["ledger"])
def get_ledger_snapshot(db: Session = Depends(get_db)) -> LedgerSnapshotResponse:
    """Publicly return a compact ledger integrity, artifact-type, and key-state summary."""
    return ledger.get_snapshot(db)


@app.get("/proof/{block_index}", response_model=ProvenanceProofReceipt, tags=["ledger"])
def get_proof(
    block_index: int = Path(..., ge=0),
    db: Session = Depends(get_db),
) -> ProvenanceProofReceipt:
    """Publicly return a verifiable dual-signature proof receipt for a block index."""
    try:
        return ledger.get_proof_receipt(db, block_index)
    except IndexError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@app.get("/audit", response_model=AuditLogListResponse, tags=["audit"])
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Publicly return recent security and ledger audit events ordered newest-first."""
    return list_audit_events(db, limit=limit)


@app.get("/audit/bundle", response_model=AuditBundleResponse, tags=["audit"])
def get_audit_bundle(db: Session = Depends(get_db)) -> AuditBundleResponse:
    """Publicly export a signed, timestamped Chain Audit Bundle for external inspection."""
    return build_signed_audit_bundle(db, ledger=ledger)


@app.post("/dev/tamper", response_model=LedgerBlock, tags=["dev"])
def dev_tamper_block(
    payload: TamperRequest,
    _dev_guard: None = Depends(_require_dev_mode),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LedgerBlock:
    """Authenticated dev-only endpoint to mutate a block field and test tamper detection."""
    try:
        block = ledger.tamper_block(
            db,
            index=payload.index,
            field=payload.field,
            new_value=payload.new_value,
        )
        record_audit_event(
            db,
            action="dev_tamper",
            outcome="success",
            actor_email=current_user.email,
            metadata={"block_index": payload.index, "field": payload.field},
        )
        return block
    except IndexError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.post("/dev/reset", response_model=ResetResponse, tags=["dev"])
def dev_reset_ledger(
    payload: Optional[ResetRequest] = Body(default=None),
    _dev_guard: None = Depends(_require_dev_mode),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ResetResponse:
    """Authenticated dev-only endpoint to reset ledger_blocks without deleting user accounts."""
    seed_demo = payload.seed_demo if payload is not None else False
    if seed_demo:
        blocks = ledger.seed_demo_chain(db, creator=current_user)
        message = "Ledger reset and seeded with 3 dual-signed demo provenance blocks."
    else:
        ledger.reset_chain(db)
        blocks = ledger.get_blocks(db)
        message = "Ledger cleared (accounts and keys preserved)."

    record_audit_event(
        db,
        action="dev_reset",
        outcome="success",
        actor_email=current_user.email,
        metadata={"seed_demo": seed_demo, "chain_length": len(blocks)},
    )

    return ResetResponse(
        message=message,
        seeded=seed_demo,
        chain_length=len(blocks),
        blocks=blocks,
    )
