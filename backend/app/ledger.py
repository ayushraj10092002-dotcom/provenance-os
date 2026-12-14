"""SQLite-backed dual-signature hash-chain ledger for text and binary file artifacts."""

import json
from datetime import datetime, timezone
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .database import BlockAttestationRecord, CreatorKeyRecord, LedgerBlockRecord, UserRecord
from .hashing import (
    compute_artifact_hash,
    compute_public_key_fingerprint,
    compute_segment_hashes,
    compute_sha256,
    decrypt_creator_private_key,
    extract_candidate_segments,
    get_signing_key,
    get_signing_metadata,
    is_valid_sha256_hex,
    sign_attestation_payload,
    sign_block_with_dual_keys,
    verify_attestation_signature,
    verify_dual_signatures,
)
from .models import (
    ArtifactCreateRequest,
    ArtifactHashCheck,
    ArtifactType,
    AttestationCreateRequest,
    AttestationRole,
    AuthoringMode,
    BlockAttestation,
    FileVerificationResponse,
    ForensicFinding,
    ForensicsReport,
    LedgerBlock,
    LedgerSnapshotResponse,
    ProvenanceProofReceipt,
    ReceiptVerifyRequest,
    ReceiptVerifyResponse,
    RedactedVerifyRequest,
    RedactedVerifyResponse,
    SigningMetadata,
    VerificationResponse,
)

GENESIS_PREVIOUS_HASH = "GENESIS"
_VALID_TAMPER_FIELDS = frozenset(LedgerBlock.model_fields.keys()) - {"attestations"}


def _decode_str_list(raw_json: Optional[str]) -> list[str]:
    if not raw_json:
        return []
    try:
        loaded = json.loads(raw_json)
        return [str(item) for item in loaded] if isinstance(loaded, list) else []
    except json.JSONDecodeError:
        return []


def _attestation_record_to_model(
    record: BlockAttestationRecord, block_artifact_hash: str
) -> BlockAttestation:
    role: AttestationRole = record.attestation_role  # type: ignore[assignment]
    sig_valid = verify_attestation_signature(
        block_index=record.block_index,
        artifact_hash=block_artifact_hash,
        attestation_role=record.attestation_role,
        note=record.note,
        timestamp=record.created_at,
        attester_public_key_hex=record.attester_public_key,
        signature_hex=record.signature_hex,
    )
    return BlockAttestation(
        id=record.id,
        block_index=record.block_index,
        attester_user_id=record.attester_user_id,
        attester_name=record.attester_name,
        attester_email=record.attester_email,
        attester_public_key=record.attester_public_key,
        attester_key_fingerprint=compute_public_key_fingerprint(record.attester_public_key),
        attestation_role=role,
        note=record.note,
        signature_hex=record.signature_hex,
        created_at=record.created_at,
        signature_valid=sig_valid,
    )


def _record_to_model(
    record: LedgerBlockRecord, attestations: Optional[list[BlockAttestation]] = None
) -> LedgerBlock:
    mode: AuthoringMode = record.authoring_mode  # type: ignore[assignment]
    artifact_type: ArtifactType = record.artifact_type  # type: ignore[assignment]
    return LedgerBlock(
        index=record.index,
        timestamp=record.timestamp,
        artifact_hash=record.artifact_hash,
        previous_hash=record.previous_hash,
        authoring_mode=mode,
        creator_id=record.creator_id,
        creator_name=record.creator_name,
        creator_public_key=record.creator_public_key,
        creator_signature=record.creator_signature,
        signature_or_digest=record.signature_or_digest,
        artifact_type=artifact_type,
        title=record.title,
        content=record.content,
        file_name=record.file_name,
        file_size=record.file_size,
        mime_type=record.mime_type,
        notes=record.notes,
        parent_hash=record.parent_hash,
        disclosed_segments=_decode_str_list(record.disclosed_segments),
        redacted_sections=_decode_str_list(record.redacted_sections),
        segment_hashes=_decode_str_list(record.segment_hashes),
        redaction_note=record.redaction_note,
        attestations=attestations or [],
    )


def _trace_lineage(blocks: list[LedgerBlock], target_block: LedgerBlock) -> list[LedgerBlock]:
    """Trace parent-child ancestry chronologically up to target_block."""
    chain: list[LedgerBlock] = [target_block]
    visited: set[int] = {target_block.index}
    current = target_block

    while current.parent_hash:
        parent = next(
            (
                b
                for b in blocks
                if b.index < current.index
                and b.index not in visited
                and current.parent_hash
                in (b.artifact_hash, b.signature_or_digest, b.creator_signature)
            ),
            None,
        )
        if parent is None:
            break
        chain.append(parent)
        visited.add(parent.index)
        current = parent

    chain.reverse()
    return chain


class ProvenanceLedger:
    """Manages a persistent, dual-signed hash chain stored in SQLite."""

    def __init__(self, notary_key: Optional[Ed25519PrivateKey] = None) -> None:
        """Initialize ledger helpers and in-memory text submission cache."""
        self._notary_key: Optional[Ed25519PrivateKey] = notary_key
        self._artifact_submissions: dict[int, tuple[ArtifactCreateRequest, str]] = {}

    def _active_notary_key(self) -> Ed25519PrivateKey:
        return self._notary_key or get_signing_key()

    def get_blocks(self, db: Session) -> list[LedgerBlock]:
        """Return all persisted ledger blocks with dynamically verified co-attestations."""
        records = db.scalars(
            select(LedgerBlockRecord).order_by(LedgerBlockRecord.index.asc())
        ).all()
        attestation_rows = db.scalars(
            select(BlockAttestationRecord).order_by(BlockAttestationRecord.id.asc())
        ).all()

        hash_by_index = {item.index: item.artifact_hash for item in records}
        attestations_by_index: dict[int, list[BlockAttestation]] = {}
        for att in attestation_rows:
            block_hash = hash_by_index.get(att.block_index, "")
            attestations_by_index.setdefault(att.block_index, []).append(
                _attestation_record_to_model(att, block_hash)
            )

        return [
            _record_to_model(item, attestations_by_index.get(item.index, []))
            for item in records
        ]

    def attest_block(
        self,
        db: Session,
        block_index: int,
        request: AttestationCreateRequest,
        attester: UserRecord,
    ) -> BlockAttestation:
        """Sign and persist a multi-party co-attestation counter-signature on a block."""
        target = db.scalar(
            select(LedgerBlockRecord).where(LedgerBlockRecord.index == block_index)
        )
        if target is None:
            raise IndexError(f"Block index {block_index} is out of range.")

        if attester.creator_key is None:
            raise ValueError("Authenticated user does not have an active Ed25519 keypair.")

        attester_private_key = decrypt_creator_private_key(
            attester.creator_key.encrypted_private_key
        )
        attester_public_key = attester.creator_key.public_key_hex
        clean_note = request.note.strip() if request.note and request.note.strip() else None
        now_iso = datetime.now(timezone.utc).isoformat()

        signature_hex = sign_attestation_payload(
            block_index=target.index,
            artifact_hash=target.artifact_hash,
            attestation_role=request.attestation_role,
            note=clean_note,
            timestamp=now_iso,
            attester_private_key=attester_private_key,
        )

        record = BlockAttestationRecord(
            block_index=target.index,
            attester_user_id=attester.id,
            attester_name=attester.name,
            attester_email=attester.email,
            attester_public_key=attester_public_key,
            attestation_role=request.attestation_role,
            note=clean_note,
            signature_hex=signature_hex,
            created_at=now_iso,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return _attestation_record_to_model(record, target.artifact_hash)

    def _mint_block(
        self,
        db: Session,
        creator: UserRecord,
        artifact_hash: str,
        authoring_mode: AuthoringMode,
        parent_hash: Optional[str],
        artifact_type: ArtifactType,
        title: Optional[str],
        notes: Optional[str],
        content: Optional[str] = None,
        file_name: Optional[str] = None,
        file_size: Optional[int] = None,
        mime_type: Optional[str] = None,
        disclosed_segments: Optional[list[str]] = None,
        redacted_sections: Optional[list[str]] = None,
        segment_hashes: Optional[list[str]] = None,
        redaction_note: Optional[str] = None,
    ) -> LedgerBlock:
        """Validate lineage, dual-sign, and persist a new LedgerBlockRecord."""
        if creator.creator_key is None:
            raise ValueError("Authenticated user does not have an assigned Ed25519 keypair.")

        creator_private_key = decrypt_creator_private_key(
            creator.creator_key.encrypted_private_key
        )
        creator_public_key = creator.creator_key.public_key_hex

        existing_blocks = self.get_blocks(db)
        normalized_parent = parent_hash.strip() if parent_hash and parent_hash.strip() else None

        if not existing_blocks:
            if normalized_parent is not None:
                raise ValueError("Cannot reference a parent_hash on the genesis block.")
            previous_hash = GENESIS_PREVIOUS_HASH
        else:
            latest_block = existing_blocks[-1]
            if normalized_parent is not None and normalized_parent not in (
                latest_block.artifact_hash,
                latest_block.signature_or_digest,
                latest_block.creator_signature,
            ):
                raise ValueError(
                    "parent_hash must match the latest block's artifact_hash or signature."
                )
            previous_hash = latest_block.signature_or_digest

        index = len(existing_blocks)
        timestamp = datetime.now(timezone.utc).isoformat()

        _, creator_sig, notary_sig = sign_block_with_dual_keys(
            index=index,
            timestamp=timestamp,
            artifact_hash=artifact_hash,
            previous_hash=previous_hash,
            authoring_mode=authoring_mode,
            creator_id=creator.id,
            creator_name=creator.name,
            creator_public_key=creator_public_key,
            creator_private_key=creator_private_key,
            notary_private_key=self._active_notary_key(),
        )

        clean_notes = notes.strip() if notes and notes.strip() else None
        clean_redaction_note = (
            redaction_note.strip() if redaction_note and redaction_note.strip() else None
        )
        clean_disclosed = [s.strip() for s in (disclosed_segments or []) if s and s.strip()]
        clean_redacted = [s.strip() for s in (redacted_sections or []) if s and s.strip()]
        clean_seg_hashes = list(segment_hashes or [])

        record = LedgerBlockRecord(
            index=index,
            timestamp=timestamp,
            artifact_hash=artifact_hash,
            previous_hash=previous_hash,
            authoring_mode=authoring_mode,
            creator_id=creator.id,
            creator_name=creator.name,
            creator_public_key=creator_public_key,
            creator_signature=creator_sig,
            signature_or_digest=notary_sig,
            artifact_type=artifact_type,
            title=title.strip() if title and title.strip() else None,
            content=content,
            file_name=file_name,
            file_size=file_size,
            mime_type=mime_type,
            notes=clean_notes,
            parent_hash=normalized_parent,
            disclosed_segments=json.dumps(clean_disclosed) if clean_disclosed else None,
            redacted_sections=json.dumps(clean_redacted) if clean_redacted else None,
            segment_hashes=json.dumps(clean_seg_hashes) if clean_seg_hashes else None,
            redaction_note=clean_redaction_note,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return _record_to_model(record)

    def append_artifact(
        self, db: Session, request: ArtifactCreateRequest, creator: UserRecord
    ) -> LedgerBlock:
        """Hash a text/prompt payload, dual-sign, and append a block."""
        normalized_parent = (
            request.parent_hash.strip()
            if request.parent_hash and request.parent_hash.strip()
            else None
        )
        artifact_hash = compute_artifact_hash(
            title=request.title,
            content=request.content,
            creator_name=creator.name,
            authoring_mode=request.authoring_mode,
            parent_hash=normalized_parent,
        )
        segment_hashes = compute_segment_hashes(
            content=request.content,
            disclosed_segments=request.disclosed_segments,
        )
        block = self._mint_block(
            db=db,
            creator=creator,
            artifact_hash=artifact_hash,
            authoring_mode=request.authoring_mode,
            parent_hash=normalized_parent,
            artifact_type="text",
            title=request.title,
            notes=request.notes,
            content=request.content,
            disclosed_segments=request.disclosed_segments,
            redacted_sections=request.redacted_sections,
            segment_hashes=segment_hashes,
            redaction_note=request.redaction_note,
        )
        self._artifact_submissions[block.index] = (request, creator.name)
        return block

    def append_file_artifact(
        self,
        db: Session,
        creator: UserRecord,
        title: str,
        authoring_mode: AuthoringMode,
        file_hash: str,
        file_name: str,
        file_size: int,
        mime_type: str,
        parent_hash: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> LedgerBlock:
        """Record a binary file's streaming SHA-256 fingerprint and metadata (no raw blob)."""
        return self._mint_block(
            db=db,
            creator=creator,
            artifact_hash=file_hash,
            authoring_mode=authoring_mode,
            parent_hash=parent_hash,
            artifact_type="file",
            title=title or file_name,
            notes=notes,
            file_name=file_name,
            file_size=file_size,
            mime_type=mime_type,
        )

    def verify_chain(self, db: Session) -> VerificationResponse:
        """Audit every block and produce a full Tamper Forensics X-Ray report."""
        blocks = self.get_blocks(db)
        notary_public_key = self._active_notary_key().public_key()
        findings: list[ForensicFinding] = []
        broken_set: set[int] = set()

        for expected_index, block in enumerate(blocks):
            if block.index != expected_index:
                broken_set.add(expected_index)
                findings.append(
                    ForensicFinding(
                        block_index=expected_index,
                        issue_type="broken_parent_link",
                        detail=f"Expected sequential index {expected_index}, found {block.index}.",
                    )
                )

            expected_previous = (
                GENESIS_PREVIOUS_HASH
                if expected_index == 0
                else blocks[expected_index - 1].signature_or_digest
            )
            if block.previous_hash != expected_previous:
                broken_set.add(expected_index)
                findings.append(
                    ForensicFinding(
                        block_index=expected_index,
                        issue_type="broken_parent_link",
                        detail=(
                            "previous_hash does not match GENESIS."
                            if expected_index == 0
                            else f"previous_hash does not match Block #{expected_index - 1} notary signature."
                        ),
                    )
                )

            if block.parent_hash:
                parent_exists = any(
                    b.index < expected_index
                    and block.parent_hash
                    in (b.artifact_hash, b.signature_or_digest, b.creator_signature)
                    for b in blocks[:expected_index]
                )
                if not parent_exists:
                    broken_set.add(expected_index)
                    findings.append(
                        ForensicFinding(
                            block_index=expected_index,
                            issue_type="broken_parent_link",
                            detail="Declared parent_hash does not match any preceding block.",
                        )
                    )

            hash_failed = False
            if not is_valid_sha256_hex(block.artifact_hash):
                hash_failed = True
                findings.append(
                    ForensicFinding(
                        block_index=expected_index,
                        issue_type="hash_mismatch",
                        detail="Recorded artifact_hash is not a valid 64-character SHA-256 hex digest.",
                    )
                )
            elif (
                block.artifact_type == "text"
                and block.content is not None
                and block.title is not None
            ):
                recomputed = compute_artifact_hash(
                    title=block.title,
                    content=block.content,
                    creator_name=block.creator_name,
                    authoring_mode=block.authoring_mode,
                    parent_hash=block.parent_hash,
                )
                if recomputed != block.artifact_hash:
                    hash_failed = True
                    findings.append(
                        ForensicFinding(
                            block_index=expected_index,
                            issue_type="hash_mismatch",
                            detail=(
                                "Recomputed text artifact SHA-256 does not match recorded artifact_hash."
                            ),
                        )
                    )
            if hash_failed:
                broken_set.add(expected_index)

            creator_valid, notary_valid, _ = verify_dual_signatures(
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
                notary_public_key=notary_public_key,
            )
            if not creator_valid:
                broken_set.add(expected_index)
                findings.append(
                    ForensicFinding(
                        block_index=expected_index,
                        issue_type="creator_signature_invalid",
                        detail="Creator Ed25519 signature failed verification against expected block hash.",
                    )
                )
            if not notary_valid:
                broken_set.add(expected_index)
                findings.append(
                    ForensicFinding(
                        block_index=expected_index,
                        issue_type="notary_signature_invalid",
                        detail="ProvenanceOS notary Ed25519 signature failed verification.",
                    )
                )

        broken_indices = sorted(broken_set)
        if broken_indices:
            first_broken = broken_indices[0]
            downstream_impacted_indices = [
                idx for idx in range(first_broken + 1, len(blocks)) if idx not in broken_set
            ]
        else:
            downstream_impacted_indices = []

        tampering_detected = len(broken_indices) > 0
        forensics = ForensicsReport(
            broken_indices=broken_indices,
            downstream_impacted_indices=downstream_impacted_indices,
            findings=findings,
        )

        return VerificationResponse(
            is_valid=not tampering_detected,
            chain_length=len(blocks),
            blocks=blocks,
            tampering_detected=tampering_detected,
            forensics=forensics,
        )

    def verify_file(
        self,
        db: Session,
        computed_file_hash: str,
        file_name: Optional[str],
        file_size: int,
        block_index: Optional[int] = None,
    ) -> FileVerificationResponse:
        """Check whether an uploaded file's SHA-256 matches an authentic dual-signed block."""
        blocks = self.get_blocks(db)
        chain_audit = self.verify_chain(db)

        matched_block: Optional[LedgerBlock] = None
        if block_index is not None:
            if block_index < 0 or block_index >= len(blocks):
                return FileVerificationResponse(
                    status="UNVERIFIED / MODIFIED FILE",
                    verified=False,
                    message=f"Block #{block_index} does not exist in the ledger.",
                    computed_file_hash=computed_file_hash,
                    file_name=file_name,
                    file_size=file_size,
                    chain_valid=chain_audit.is_valid,
                )
            candidate = blocks[block_index]
            if candidate.artifact_hash == computed_file_hash:
                matched_block = candidate
            else:
                return FileVerificationResponse(
                    status="UNVERIFIED / MODIFIED FILE",
                    verified=False,
                    message=(
                        f"SHA-256 mismatch against Block #{block_index}. "
                        "File has been modified or does not match the registered artifact."
                    ),
                    computed_file_hash=computed_file_hash,
                    file_name=file_name,
                    file_size=file_size,
                    chain_valid=chain_audit.is_valid,
                )
        else:
            for candidate in reversed(blocks):
                if candidate.artifact_hash == computed_file_hash:
                    matched_block = candidate
                    break

        if matched_block is None:
            return FileVerificationResponse(
                status="UNVERIFIED / MODIFIED FILE",
                verified=False,
                message=(
                    "No ledger block matches this file's SHA-256 fingerprint. "
                    "The file is unregistered or has been modified (even 1 byte alters the hash)."
                ),
                computed_file_hash=computed_file_hash,
                file_name=file_name,
                file_size=file_size,
                chain_valid=chain_audit.is_valid,
            )

        creator_valid, notary_valid, _ = verify_dual_signatures(
            index=matched_block.index,
            timestamp=matched_block.timestamp,
            artifact_hash=matched_block.artifact_hash,
            previous_hash=matched_block.previous_hash,
            authoring_mode=matched_block.authoring_mode,
            creator_id=matched_block.creator_id,
            creator_name=matched_block.creator_name,
            creator_public_key_hex=matched_block.creator_public_key,
            creator_signature=matched_block.creator_signature,
            signature_or_digest=matched_block.signature_or_digest,
            notary_public_key=self._active_notary_key().public_key(),
        )
        dual_valid = creator_valid and notary_valid
        verified = dual_valid and chain_audit.is_valid
        lineage = _trace_lineage(blocks, matched_block)

        if verified:
            message = (
                f"Authentic file verified against Block #{matched_block.index} "
                f"(signed by {matched_block.creator_name})."
            )
        else:
            message = (
                f"File hash matched Block #{matched_block.index}, but chain/signature integrity "
                "failed verification."
            )

        return FileVerificationResponse(
            status="VERIFIED" if verified else "UNVERIFIED / MODIFIED FILE",
            verified=verified,
            message=message,
            computed_file_hash=computed_file_hash,
            file_name=file_name,
            file_size=file_size,
            matched_block=matched_block,
            creator_name=matched_block.creator_name,
            creator_id=matched_block.creator_id,
            creator_public_key=matched_block.creator_public_key,
            creator_signature_valid=creator_valid,
            notary_signature_valid=notary_valid,
            dual_signature_valid=dual_valid,
            chain_valid=chain_audit.is_valid,
            lineage=lineage,
        )

    def tamper_block(self, db: Session, index: int, field: str, new_value: str) -> LedgerBlock:
        """Mutate a persisted block row in SQLite to simulate tampering for verification tests."""
        records = db.scalars(
            select(LedgerBlockRecord).order_by(LedgerBlockRecord.index.asc())
        ).all()
        if index < 0 or index >= len(records):
            raise IndexError(f"Block index {index} is out of range.")
        if field not in _VALID_TAMPER_FIELDS:
            raise ValueError(
                f"Invalid field '{field}'. Must be one of: {sorted(_VALID_TAMPER_FIELDS)}."
            )

        target_record = records[index]
        coerced_value: int | str = new_value
        if field in ("index", "file_size"):
            try:
                coerced_value = int(new_value)
            except ValueError as exc:
                raise ValueError(f"Field '{field}' requires an integer value.") from exc
        elif field == "authoring_mode" and new_value not in ("human", "ai_assisted", "unverified"):
            raise ValueError(
                "Field 'authoring_mode' must be one of: 'human', 'ai_assisted', 'unverified'."
            )
        elif field == "artifact_type" and new_value not in ("text", "file"):
            raise ValueError("Field 'artifact_type' must be 'text' or 'file'.")

        setattr(target_record, field, coerced_value)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise ValueError(
                f"Tampering '{field}' violated database uniqueness or schema constraints."
            ) from exc
        db.refresh(target_record)
        return _record_to_model(target_record)

    def reset_chain(self, db: Session) -> None:
        """Clear ledger_blocks and block_attestations without touching user accounts or keys."""
        db.execute(delete(BlockAttestationRecord))
        db.execute(delete(LedgerBlockRecord))
        db.commit()
        self._artifact_submissions.clear()

    def seed_demo_chain(self, db: Session, creator: UserRecord) -> list[LedgerBlock]:
        """Reset ledger_blocks and seed 3 dual-signed demo blocks under the authenticated user."""
        self.reset_chain(db)

        genesis = self.append_artifact(
            db,
            ArtifactCreateRequest(
                title="Human Field Notes v1",
                content=(
                    "Section 1: Observational Hypothesis\n"
                    "Primary sensor readings collected manually across 12 stations.\n"
                    "Baseline variance remains within +/- 0.4% calibration bounds.\n"
                    "Drafted manually without generative assistance."
                ),
                authoring_mode="human",
                parent_hash=None,
                notes="Initial human-authored research draft.",
            ),
            creator=creator,
        )
        assisted = self.append_artifact(
            db,
            ArtifactCreateRequest(
                title="Literature Synthesis Outline",
                content=(
                    "Section 1: Observational Hypothesis\n"
                    "Primary sensor readings collected manually across 12 stations.\n"
                    "AI-Assisted Summary: Cross-referenced readings against 2025 benchmark studies.\n"
                    "Baseline variance remains within +/- 0.4% calibration bounds.\n"
                    "Added structured methodology comparison table for peer review."
                ),
                authoring_mode="ai_assisted",
                parent_hash=genesis.artifact_hash,
                notes="Derived synthesis linked to Block #0.",
                disclosed_segments=[
                    "Section 1: Observational Hypothesis",
                    "Primary sensor readings collected manually across 12 stations.",
                    "AI-Assisted Summary: Cross-referenced readings against 2025 benchmark studies.",
                ],
                redacted_sections=[
                    "Station Calibration Bounds (+/- 0.4%)",
                    "Internal Methodology Comparison Table",
                ],
                redaction_note=(
                    "Hypothesis and AI summary disclosed publicly; calibration bounds "
                    "and internal methodology table redacted."
                ),
            ),
            creator=creator,
        )
        self.append_artifact(
            db,
            ArtifactCreateRequest(
                title="Final Peer-Reviewed Revision",
                content=(
                    "Section 1: Verified Observational Hypothesis\n"
                    "Primary sensor readings collected manually across 12 stations.\n"
                    "Cross-referenced readings against 2025 benchmark studies (verified by author).\n"
                    "Baseline variance remains within +/- 0.4% calibration bounds.\n"
                    "Final editorial sign-off complete; ready for publication."
                ),
                authoring_mode="human",
                parent_hash=assisted.artifact_hash,
                notes="Final editorial sign-off derived from Block #1.",
            ),
            creator=creator,
        )
        return self.get_blocks(db)

    def get_proof_receipt(self, db: Session, block_index: int) -> ProvenanceProofReceipt:
        """Build a publicly verifiable dual-signature proof receipt for a ledger block."""
        blocks = self.get_blocks(db)
        if block_index < 0 or block_index >= len(blocks):
            raise IndexError(f"Block index {block_index} is out of range.")

        block = blocks[block_index]
        chain_audit = self.verify_chain(db)

        expected_previous = (
            GENESIS_PREVIOUS_HASH
            if block_index == 0
            else blocks[block_index - 1].signature_or_digest
        )
        previous_link_valid = block.previous_hash == expected_previous

        creator_valid, notary_valid, expected_block_hash = verify_dual_signatures(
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
            notary_public_key=self._active_notary_key().public_key(),
        )
        dual_valid = creator_valid and notary_valid

        recomputed_artifact_hash: Optional[str] = None
        matches_original_payload: Optional[bool] = None
        if block.artifact_type == "text" and block.content is not None and block.title is not None:
            recomputed_artifact_hash = compute_artifact_hash(
                title=block.title,
                content=block.content,
                creator_name=block.creator_name,
                authoring_mode=block.authoring_mode,
                parent_hash=block.parent_hash,
            )
            matches_original_payload = recomputed_artifact_hash == block.artifact_hash
        else:
            submission_entry = self._artifact_submissions.get(block_index)
            if submission_entry is not None:
                submission, bound_creator_name = submission_entry
                recomputed_artifact_hash = compute_artifact_hash(
                    title=submission.title,
                    content=submission.content,
                    creator_name=bound_creator_name,
                    authoring_mode=submission.authoring_mode,
                    parent_hash=submission.parent_hash,
                )
                matches_original_payload = recomputed_artifact_hash == block.artifact_hash

        return ProvenanceProofReceipt(
            issued_at=datetime.now(timezone.utc).isoformat(),
            block_index=block_index,
            block=block,
            expected_block_hash=expected_block_hash,
            creator_public_key=block.creator_public_key,
            creator_signature_valid=creator_valid,
            notary_signature_valid=notary_valid,
            dual_signature_valid=dual_valid,
            block_signature_valid=dual_valid,
            previous_link_valid=previous_link_valid,
            chain_valid=chain_audit.is_valid,
            tampering_detected=chain_audit.tampering_detected,
            artifact_hash_check=ArtifactHashCheck(
                recorded_artifact_hash=block.artifact_hash,
                is_valid_sha256_hex=is_valid_sha256_hex(block.artifact_hash),
                recomputed_artifact_hash=recomputed_artifact_hash,
                matches_original_payload=matches_original_payload,
            ),
            signing_metadata=SigningMetadata(**get_signing_metadata(self._active_notary_key())),
            lineage=_trace_lineage(blocks, block),
            forensics=chain_audit.forensics,
        )

    def verify_redacted(
        self, db: Session, request: RedactedVerifyRequest
    ) -> RedactedVerifyResponse:
        """Verify full text or selectively disclosed segments against a ledger block."""
        blocks = self.get_blocks(db)
        chain_audit = self.verify_chain(db)
        computed_text_hash = compute_sha256(request.original_or_disclosed_text)

        target_block: Optional[LedgerBlock] = None
        if request.block_index is not None:
            if 0 <= request.block_index < len(blocks):
                target_block = blocks[request.block_index]
        elif request.expected_artifact_hash:
            target_hash = request.expected_artifact_hash.strip()
            target_block = next((b for b in blocks if b.artifact_hash == target_hash), None)

        if target_block is None:
            return RedactedVerifyResponse(
                status="MISMATCH_OR_TAMPERED",
                verified=False,
                message="No matching ledger block found for the provided block_index or artifact hash.",
                block_index=request.block_index,
                computed_text_hash=computed_text_hash,
                chain_valid=chain_audit.is_valid,
            )

        if target_block.artifact_type != "text":
            return RedactedVerifyResponse(
                status="MISMATCH_OR_TAMPERED",
                verified=False,
                message=f"Block #{target_block.index} is a binary file artifact; use /verify/file instead.",
                block_index=target_block.index,
                matched_block=target_block,
                computed_text_hash=computed_text_hash,
                chain_valid=chain_audit.is_valid,
            )

        creator_valid, notary_valid, _ = verify_dual_signatures(
            index=target_block.index,
            timestamp=target_block.timestamp,
            artifact_hash=target_block.artifact_hash,
            previous_hash=target_block.previous_hash,
            authoring_mode=target_block.authoring_mode,
            creator_id=target_block.creator_id,
            creator_name=target_block.creator_name,
            creator_public_key_hex=target_block.creator_public_key,
            creator_signature=target_block.creator_signature,
            signature_or_digest=target_block.signature_or_digest,
            notary_public_key=self._active_notary_key().public_key(),
        )
        dual_valid = creator_valid and notary_valid
        block_broken = target_block.index in chain_audit.forensics.broken_indices

        if not (dual_valid and chain_audit.is_valid and not block_broken):
            return RedactedVerifyResponse(
                status="MISMATCH_OR_TAMPERED",
                verified=False,
                message=(
                    f"Block #{target_block.index} or its ancestor chain failed cryptographic "
                    "integrity checks; cannot verify disclosure."
                ),
                block_index=target_block.index,
                matched_block=target_block,
                computed_text_hash=computed_text_hash,
                redacted_sections=target_block.redacted_sections,
                redaction_note=target_block.redaction_note,
                dual_signature_valid=dual_valid,
                chain_valid=chain_audit.is_valid,
            )

        if not request.original_or_disclosed_text.strip():
            return RedactedVerifyResponse(
                status="MISMATCH_OR_TAMPERED",
                verified=False,
                message="Submitted verification text cannot be empty or whitespace-only.",
                block_index=target_block.index,
                matched_block=target_block,
                computed_text_hash=computed_text_hash,
                redacted_sections=target_block.redacted_sections,
                redaction_note=target_block.redaction_note,
                dual_signature_valid=dual_valid,
                chain_valid=chain_audit.is_valid,
            )

        # 1. Check full canonical artifact hash match first
        if target_block.title is not None:
            full_candidate_hash = compute_artifact_hash(
                title=target_block.title,
                content=request.original_or_disclosed_text,
                creator_name=target_block.creator_name,
                authoring_mode=target_block.authoring_mode,
                parent_hash=target_block.parent_hash,
            )
            if full_candidate_hash == target_block.artifact_hash:
                return RedactedVerifyResponse(
                    status="FULL_MATCH",
                    verified=True,
                    message=(
                        f"Exact full-text canonical SHA-256 match verified against Block #{target_block.index}."
                    ),
                    block_index=target_block.index,
                    matched_block=target_block,
                    computed_text_hash=full_candidate_hash,
                    matched_segments_count=len(target_block.segment_hashes) or 1,
                    submitted_segments_count=1,
                    redacted_sections=target_block.redacted_sections,
                    redaction_note=target_block.redaction_note,
                    dual_signature_valid=dual_valid,
                    chain_valid=chain_audit.is_valid,
                )

        # 2. If disclosed_only is enabled, verify disclosed lines/segments against stored segment digests
        if request.disclosed_only:
            stored_hashes = set(target_block.segment_hashes)
            if not stored_hashes and target_block.content:
                stored_hashes = set(
                    compute_segment_hashes(
                        target_block.content, target_block.disclosed_segments or None
                    )
                )

            submitted_lines = [
                line.strip()
                for line in request.original_or_disclosed_text.splitlines()
                if line.strip()
            ]
            if not submitted_lines:
                submitted_lines = extract_candidate_segments(request.original_or_disclosed_text)

            matched_count = sum(
                1 for line in submitted_lines if compute_sha256(line) in stored_hashes
            )
            if submitted_lines and matched_count == len(submitted_lines):
                return RedactedVerifyResponse(
                    status="PARTIAL_DISCLOSURE_VERIFIED",
                    verified=True,
                    message=(
                        f"Verified {matched_count} disclosed segment(s) against Block "
                        f"#{target_block.index} cryptographic segment digests."
                    ),
                    block_index=target_block.index,
                    matched_block=target_block,
                    computed_text_hash=computed_text_hash,
                    matched_segments_count=matched_count,
                    submitted_segments_count=len(submitted_lines),
                    redacted_sections=target_block.redacted_sections,
                    redaction_note=target_block.redaction_note,
                    dual_signature_valid=dual_valid,
                    chain_valid=chain_audit.is_valid,
                )

            return RedactedVerifyResponse(
                status="MISMATCH_OR_TAMPERED",
                verified=False,
                message=(
                    f"Only {matched_count}/{len(submitted_lines)} submitted segment(s) matched "
                    f"Block #{target_block.index} disclosed digests."
                ),
                block_index=target_block.index,
                matched_block=target_block,
                computed_text_hash=computed_text_hash,
                matched_segments_count=matched_count,
                submitted_segments_count=len(submitted_lines),
                redacted_sections=target_block.redacted_sections,
                redaction_note=target_block.redaction_note,
                dual_signature_valid=dual_valid,
                chain_valid=chain_audit.is_valid,
            )

        return RedactedVerifyResponse(
            status="MISMATCH_OR_TAMPERED",
            verified=False,
            message=(
                f"Submitted text does not match Block #{target_block.index}'s canonical artifact hash. "
                "Enable 'Disclosed snippet only' to test a selectively disclosed excerpt."
            ),
            block_index=target_block.index,
            matched_block=target_block,
            computed_text_hash=computed_text_hash,
            redacted_sections=target_block.redacted_sections,
            redaction_note=target_block.redaction_note,
            dual_signature_valid=dual_valid,
            chain_valid=chain_audit.is_valid,
        )

    def verify_receipt(
        self, db: Session, request: ReceiptVerifyRequest
    ) -> ReceiptVerifyResponse:
        """Verify an exported proof receipt against Ed25519 keys and the live SQLite ledger."""
        blocks = self.get_blocks(db)
        chain_audit = self.verify_chain(db)

        receipt_block = request.block
        target_index = (
            request.block_index if request.block_index is not None else receipt_block.index
        )
        creator_sig = request.creator_signature or receipt_block.creator_signature
        notary_sig = request.signature_or_digest or receipt_block.signature_or_digest

        mismatches: list[str] = []
        if request.block_index is not None and request.block_index != receipt_block.index:
            mismatches.append(
                f"Top-level block_index ({request.block_index}) does not match block.index ({receipt_block.index})."
            )
        if (
            request.creator_signature is not None
            and request.creator_signature != receipt_block.creator_signature
        ):
            mismatches.append("Top-level creator_signature does not match block.creator_signature.")
        if (
            request.signature_or_digest is not None
            and request.signature_or_digest != receipt_block.signature_or_digest
        ):
            mismatches.append(
                "Top-level signature_or_digest does not match block.signature_or_digest."
            )

        creator_valid, notary_valid, recomputed_hash = verify_dual_signatures(
            index=receipt_block.index,
            timestamp=receipt_block.timestamp,
            artifact_hash=receipt_block.artifact_hash,
            previous_hash=receipt_block.previous_hash,
            authoring_mode=receipt_block.authoring_mode,
            creator_id=receipt_block.creator_id,
            creator_name=receipt_block.creator_name,
            creator_public_key_hex=receipt_block.creator_public_key,
            creator_signature=creator_sig,
            signature_or_digest=notary_sig,
            notary_public_key=self._active_notary_key().public_key(),
        )

        expected_hash_valid = request.expected_block_hash == recomputed_hash
        if not expected_hash_valid:
            mismatches.append("expected_block_hash does not match recomputed canonical block hash.")
        if not creator_valid:
            mismatches.append("Creator Ed25519 signature failed verification.")
        if not notary_valid:
            mismatches.append("ProvenanceOS notary Ed25519 signature failed verification.")

        matches_live_ledger = False
        if target_index < 0 or target_index >= len(blocks):
            mismatches.append(f"Block #{target_index} does not exist in the live SQLite ledger.")
        else:
            live_block = blocks[target_index]
            compared_fields = (
                "index",
                "timestamp",
                "artifact_hash",
                "previous_hash",
                "authoring_mode",
                "creator_id",
                "creator_name",
                "creator_public_key",
                "creator_signature",
                "signature_or_digest",
            )
            differing = [
                f
                for f in compared_fields
                if getattr(live_block, f) != getattr(receipt_block, f)
            ]
            if differing:
                mismatches.append(
                    f"Receipt differs from live ledger Block #{target_index} on: {', '.join(differing)}."
                )
            else:
                matches_live_ledger = True

        if not chain_audit.is_valid:
            mismatches.append("Live ledger chain integrity audit currently reports tampering.")

        verified = (
            expected_hash_valid
            and creator_valid
            and notary_valid
            and matches_live_ledger
            and chain_audit.is_valid
            and len(mismatches) == 0
        )

        message = (
            f"Proof receipt for Block #{target_index} verified against Ed25519 keys and live SQLite ledger."
            if verified
            else f"Proof receipt verification failed ({len(mismatches)} mismatch/integrity issue(s))."
        )

        return ReceiptVerifyResponse(
            status="RECEIPT_VERIFIED" if verified else "MISMATCH_OR_TAMPERED",
            verified=verified,
            message=message,
            block_index=target_index,
            expected_block_hash_valid=expected_hash_valid,
            creator_signature_valid=creator_valid,
            notary_signature_valid=notary_valid,
            matches_live_ledger=matches_live_ledger,
            chain_valid=chain_audit.is_valid,
            mismatches=mismatches,
        )

    def get_snapshot(self, db: Session) -> LedgerSnapshotResponse:
        """Build a compact public summary of chain integrity, blocks, and creator key state."""
        audit = self.verify_chain(db)
        blocks = audit.blocks

        text_blocks = sum(1 for b in blocks if b.artifact_type == "text")
        file_blocks = sum(1 for b in blocks if b.artifact_type == "file")
        authoring_breakdown = {
            "human": sum(1 for b in blocks if b.authoring_mode == "human"),
            "ai_assisted": sum(1 for b in blocks if b.authoring_mode == "ai_assisted"),
            "unverified": sum(1 for b in blocks if b.authoring_mode == "unverified"),
        }

        active_keys = (
            db.scalar(
                select(func.count(CreatorKeyRecord.id)).where(
                    CreatorKeyRecord.status == "active"
                )
            )
            or 0
        )
        revoked_keys = (
            db.scalar(
                select(func.count(CreatorKeyRecord.id)).where(
                    CreatorKeyRecord.status == "revoked"
                )
            )
            or 0
        )

        latest = blocks[-1] if blocks else None
        return LedgerSnapshotResponse(
            chain_length=audit.chain_length,
            is_valid=audit.is_valid,
            tampering_detected=audit.tampering_detected,
            forensics=audit.forensics,
            text_blocks=text_blocks,
            file_blocks=file_blocks,
            authoring_breakdown=authoring_breakdown,
            active_creator_keys=int(active_keys),
            revoked_creator_keys=int(revoked_keys),
            latest_block_index=latest.index if latest else None,
            latest_artifact_hash=latest.artifact_hash if latest else None,
        )
