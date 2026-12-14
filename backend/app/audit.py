"""Security & ledger audit event logging and signed audit bundle builder."""

import hmac
import json
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .database import AuditLogRecord, CreatorKeyRecord, UserRecord
from .hashing import (
    canonicalize_payload,
    compute_sha256,
    get_signing_key,
    get_signing_metadata,
    verify_dual_signatures,
    verify_ed25519_hex_signature,
)
from .ledger import ProvenanceLedger
from .models import (
    AuditAction,
    AuditBundleResponse,
    AuditLogEntry,
    AuditLogListResponse,
    BundleVerifyRequest,
    BundleVerifyResponse,
    CreatorKeyPublicEntry,
    ForensicsReport,
    KeyStatus,
    LedgerBlock,
    SigningMetadata,
)


def record_audit_event(
    db: Session,
    action: AuditAction,
    outcome: str,
    actor_email: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> AuditLogEntry:
    """Persist a structured security or ledger event into audit_logs."""
    now_iso = datetime.now(timezone.utc).isoformat()
    payload_dict = metadata or {}
    row = AuditLogRecord(
        timestamp=now_iso,
        actor_email=actor_email,
        action=action,
        outcome=outcome,
        metadata_json=json.dumps(payload_dict, sort_keys=True, default=str),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return AuditLogEntry(
        id=row.id,
        timestamp=row.timestamp,
        actor_email=row.actor_email,
        action=row.action,
        outcome=row.outcome,
        metadata=payload_dict,
    )


def list_audit_events(db: Session, limit: int = 50) -> AuditLogListResponse:
    """Fetch recent audit_logs rows ordered newest-first."""
    clamped = max(1, min(limit, 200))
    total = db.scalar(select(func.count(AuditLogRecord.id))) or 0
    rows = db.scalars(
        select(AuditLogRecord).order_by(AuditLogRecord.id.desc()).limit(clamped)
    ).all()

    events: list[AuditLogEntry] = []
    for row in rows:
        try:
            parsed_meta = json.loads(row.metadata_json)
            if not isinstance(parsed_meta, dict):
                parsed_meta = {"raw": parsed_meta}
        except json.JSONDecodeError:
            parsed_meta = {}

        events.append(
            AuditLogEntry(
                id=row.id,
                timestamp=row.timestamp,
                actor_email=row.actor_email,
                action=row.action,
                outcome=row.outcome,
                metadata=parsed_meta,
            )
        )

    return AuditLogListResponse(total_count=int(total), events=events)


def _compute_bundle_sha256(
    *,
    bundle_version: str,
    generated_at: str,
    chain_length: int,
    is_valid: bool,
    tampering_detected: bool,
    forensics: ForensicsReport,
    notary_signing_metadata: SigningMetadata,
    creator_keys: list[CreatorKeyPublicEntry],
    blocks: list[LedgerBlock],
    recent_audit_events: list[AuditLogEntry],
) -> str:
    """Compute the deterministic canonical SHA-256 digest of a Chain Audit Bundle."""
    canonical_bundle = canonicalize_payload(
        {
            "bundle_version": bundle_version,
            "generated_at": generated_at,
            "chain_length": chain_length,
            "is_valid": is_valid,
            "tampering_detected": tampering_detected,
            "forensics": forensics.model_dump(),
            "notary_signing_metadata": notary_signing_metadata.model_dump(),
            "creator_keys": [k.model_dump() for k in creator_keys],
            "blocks": [b.model_dump() for b in blocks],
            "recent_audit_events": [e.model_dump() for e in recent_audit_events],
        }
    )
    return compute_sha256(canonical_bundle)


def build_signed_audit_bundle(
    db: Session, ledger: ProvenanceLedger, event_limit: int = 50
) -> AuditBundleResponse:
    """Assemble and Ed25519-sign a complete chain audit bundle for third-party export."""
    generated_at = datetime.now(timezone.utc).isoformat()
    verification = ledger.verify_chain(db)
    notary_meta = SigningMetadata(**get_signing_metadata())

    key_rows = db.execute(
        select(CreatorKeyRecord, UserRecord.name)
        .join(UserRecord, CreatorKeyRecord.user_id == UserRecord.id)
        .order_by(CreatorKeyRecord.id.asc())
    ).all()

    creator_keys: list[CreatorKeyPublicEntry] = []
    for key_row, creator_name in key_rows:
        status_val: KeyStatus = (
            "revoked" if key_row.status == "revoked" else "active"
        )
        creator_keys.append(
            CreatorKeyPublicEntry(
                user_id=key_row.user_id,
                creator_name=creator_name,
                public_key_hex=key_row.public_key_hex,
                key_fingerprint=key_row.key_fingerprint,
                status=status_val,
                created_at=key_row.created_at,
                rotated_at=key_row.rotated_at,
                revoked_at=key_row.revoked_at,
            )
        )

    audit_list = list_audit_events(db, limit=event_limit)

    bundle_sha256 = _compute_bundle_sha256(
        bundle_version="1.0",
        generated_at=generated_at,
        chain_length=verification.chain_length,
        is_valid=verification.is_valid,
        tampering_detected=verification.tampering_detected,
        forensics=verification.forensics,
        notary_signing_metadata=notary_meta,
        creator_keys=creator_keys,
        blocks=verification.blocks,
        recent_audit_events=audit_list.events,
    )
    notary_signature = get_signing_key().sign(bundle_sha256.encode("utf-8")).hex()

    return AuditBundleResponse(
        generated_at=generated_at,
        chain_length=verification.chain_length,
        is_valid=verification.is_valid,
        tampering_detected=verification.tampering_detected,
        forensics=verification.forensics,
        notary_signing_metadata=notary_meta,
        creator_keys=creator_keys,
        blocks=verification.blocks,
        recent_audit_events=audit_list.events,
        bundle_sha256=bundle_sha256,
        notary_bundle_signature=notary_signature,
    )


def verify_audit_bundle(request: BundleVerifyRequest) -> BundleVerifyResponse:
    """Verify an exported Audit Bundle's canonical SHA-256, Ed25519 seal, and embedded blocks."""
    chain_length = (
        request.chain_length if request.chain_length is not None else len(request.blocks)
    )
    tampering_detected = (
        request.tampering_detected
        if request.tampering_detected is not None
        else bool(
            request.forensics.broken_indices
            or request.forensics.downstream_impacted_indices
        )
    )
    is_valid = request.is_valid if request.is_valid is not None else not tampering_detected
    generated_at = request.generated_at or ""

    computed_sha256 = _compute_bundle_sha256(
        bundle_version=request.bundle_version,
        generated_at=generated_at,
        chain_length=chain_length,
        is_valid=is_valid,
        tampering_detected=tampering_detected,
        forensics=request.forensics,
        notary_signing_metadata=request.notary_signing_metadata,
        creator_keys=request.creator_keys,
        blocks=request.blocks,
        recent_audit_events=request.recent_audit_events,
    )
    claimed_sha256 = request.bundle_sha256.strip().lower()
    bundle_sha256_valid = hmac.compare_digest(computed_sha256.lower(), claimed_sha256)

    mismatches: list[str] = []
    if not bundle_sha256_valid:
        mismatches.append(
            "bundle_sha256 does not match the canonical SHA-256 digest of the bundle payload."
        )

    embedded_notary_hex = request.notary_signing_metadata.public_key_hex.strip().lower()
    notary_signature_valid = verify_ed25519_hex_signature(
        embedded_notary_hex,
        request.notary_bundle_signature,
        request.bundle_sha256.strip(),
    )
    if not notary_signature_valid:
        mismatches.append(
            "notary_bundle_signature failed Ed25519 verification against notary_signing_metadata.public_key_hex."
        )

    active_server_hex = get_signing_metadata().get("public_key_hex", "").strip().lower()
    notary_key_matches_server = bool(embedded_notary_hex) and hmac.compare_digest(
        embedded_notary_hex, active_server_hex
    )
    if not notary_key_matches_server:
        mismatches.append(
            "Bundle notary_signing_metadata.public_key_hex does not match the active ProvenanceOS server notary key."
        )

    block_count_matches = (request.chain_length is None) or (
        len(request.blocks) == request.chain_length
    )
    if not block_count_matches:
        mismatches.append(
            f"Claimed chain_length ({request.chain_length}) does not match embedded blocks count ({len(request.blocks)})."
        )

    blocks_signature_valid = True
    try:
        bundle_notary_pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(embedded_notary_hex)
        )
    except ValueError:
        bundle_notary_pub = None
        blocks_signature_valid = False

    if bundle_notary_pub is not None:
        for pos, block in enumerate(request.blocks):
            expected_prev = (
                "GENESIS" if pos == 0 else request.blocks[pos - 1].signature_or_digest
            )
            creator_ok, notary_ok, _ = verify_dual_signatures(
                index=block.index,
                timestamp=block.timestamp,
                artifact_hash=block.artifact_hash,
                previous_hash=block.previous_hash,
                authoring_mode=block.authoring_mode,
                creator_id=block.creator_id,
                creator_name=block.creator_name,
                creator_public_key_hex=block.creator_public_key,
                creator_signature=block.creator_signature,
                signature_or_digest=block.signature_or_digest,
                notary_public_key=bundle_notary_pub,
            )
            if (
                block.index != pos
                or block.previous_hash != expected_prev
                or not creator_ok
                or not notary_ok
            ):
                blocks_signature_valid = False
                break

    bundle_chain_clean = (
        is_valid
        and not tampering_detected
        and len(request.forensics.broken_indices) == 0
        and blocks_signature_valid
    )

    verified = (
        bundle_sha256_valid
        and notary_signature_valid
        and notary_key_matches_server
        and block_count_matches
        and len(mismatches) == 0
    )

    if verified and bundle_chain_clean:
        message = (
            f"Audit bundle SHA-256 and Ed25519 notary seal verified across {len(request.blocks)} block(s)."
        )
    elif verified:
        message = (
            "Audit bundle SHA-256 and Ed25519 notary seal are authentic; embedded chain snapshot records tampering."
        )
    else:
        message = (
            f"Audit bundle verification failed ({len(mismatches)} mismatch/integrity issue(s))."
        )

    return BundleVerifyResponse(
        status="BUNDLE_VERIFIED" if verified else "MISMATCH_OR_TAMPERED",
        verified=verified,
        message=message,
        bundle_version=request.bundle_version,
        generated_at=request.generated_at,
        chain_length=chain_length,
        bundle_sha256_valid=bundle_sha256_valid,
        notary_signature_valid=notary_signature_valid,
        notary_key_matches_server=notary_key_matches_server,
        blocks_signature_valid=blocks_signature_valid,
        block_count_matches=block_count_matches,
        bundle_chain_clean=bundle_chain_clean,
        computed_bundle_sha256=computed_sha256,
        claimed_bundle_sha256=request.bundle_sha256.strip(),
        mismatches=mismatches,
    )
