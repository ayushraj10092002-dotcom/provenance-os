"""Pydantic domain, authentication, and verification models for ProvenanceOS v0.2."""

from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

AuthoringMode = Literal["human", "ai_assisted", "unverified"]
ArtifactType = Literal["text", "file"]
AttestationRole = Literal["reviewer", "co_author", "notary_witness"]


class AttestationCreateRequest(BaseModel):
    """Payload to co-sign/attest an existing provenance ledger block."""

    attestation_role: AttestationRole = Field(
        default="reviewer",
        description="Co-attestation role: 'reviewer', 'co_author', or 'notary_witness'.",
    )
    note: Optional[str] = Field(
        default=None,
        max_length=1000,
        description="Optional attestation review or witness note.",
    )


class BlockAttestation(BaseModel):
    """Verified multi-party Ed25519 counter-signature attached to a ledger block."""

    id: int
    block_index: int
    attester_user_id: str
    attester_name: str
    attester_email: str
    attester_public_key: str
    attester_key_fingerprint: str
    attestation_role: AttestationRole
    note: Optional[str] = None
    signature_hex: str
    created_at: str
    signature_valid: bool


class ArtifactCreateRequest(BaseModel):
    """Input payload for registering a new content artifact in the ledger."""

    title: str = Field(..., min_length=1, max_length=200, description="Human-readable artifact title.")
    content: str = Field(
        ...,
        min_length=1,
        max_length=500_000,
        description="Raw artifact content to be hashed.",
    )
    authoring_mode: AuthoringMode = Field(
        ...,
        description="Declared provenance mode: 'human', 'ai_assisted', or 'unverified'.",
    )
    parent_hash: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Optional hash of a parent artifact for lineage/derivation tracking.",
    )
    notes: Optional[str] = Field(
        default=None,
        max_length=2000,
        description="Optional provenance notes or revision context.",
    )
    disclosed_segments: Optional[list[str]] = Field(
        default=None,
        max_length=200,
        description="Optional list of public text segments for selective disclosure verification.",
    )
    redacted_sections: Optional[list[str]] = Field(
        default=None,
        max_length=50,
        description="Optional labels of sections redacted from public disclosure.",
    )
    redaction_note: Optional[str] = Field(
        default=None,
        max_length=1000,
        description="Optional note describing what is disclosed vs redacted.",
    )
    creator_name: Optional[str] = Field(
        default=None,
        description="Ignored by v0.2+ server; creator identity is bound from authenticated user.",
    )


class LedgerBlock(BaseModel):
    """Immutable ledger entry binding an artifact hash with dual creator + notary signatures."""

    index: int = Field(..., ge=0, description="Zero-based sequential block position.")
    timestamp: str = Field(..., description="UTC ISO-8601 timestamp when the block was recorded.")
    artifact_hash: str = Field(..., description="Deterministic SHA-256 digest of the artifact.")
    previous_hash: str = Field(..., description="Notary signature of the preceding block or GENESIS.")
    authoring_mode: AuthoringMode = Field(
        ...,
        description="Provenance classification recorded for this artifact.",
    )
    creator_id: str = Field(..., description="Authenticated creator UUID bound at creation time.")
    creator_name: str = Field(..., description="Authenticated creator display name.")
    creator_public_key: str = Field(
        ..., description="Hex-encoded Ed25519 public key of the creator."
    )
    creator_signature: str = Field(
        ..., description="Personal Ed25519 signature by the creator over the block hash."
    )
    signature_or_digest: str = Field(
        ...,
        description="ProvenanceOS server notary Ed25519 signature attesting block + creator signature.",
    )
    artifact_type: ArtifactType = Field(
        default="text",
        description="Whether this block fingerprints a 'text' payload or binary 'file'.",
    )
    title: Optional[str] = Field(default=None, description="Human-readable artifact title.")
    content: Optional[str] = Field(
        default=None,
        description="Text payload stored for text artifacts (omitted for binary files).",
    )
    file_name: Optional[str] = Field(default=None, description="Original filename for file artifacts.")
    file_size: Optional[int] = Field(default=None, description="Exact byte length for file artifacts.")
    mime_type: Optional[str] = Field(default=None, description="Detected MIME type for file artifacts.")
    notes: Optional[str] = Field(default=None, description="Optional provenance/revision notes.")
    parent_hash: Optional[str] = Field(
        default=None,
        description="Optional parent artifact/block hash linking derivation lineage.",
    )
    disclosed_segments: list[str] = Field(
        default_factory=list,
        description="Declared public segments eligible for selective disclosure verification.",
    )
    redacted_sections: list[str] = Field(
        default_factory=list,
        description="Declared section labels that remain redacted.",
    )
    segment_hashes: list[str] = Field(
        default_factory=list,
        description="SHA-256 digests of disclosed segments for partial-disclosure proofs.",
    )
    redaction_note: Optional[str] = Field(
        default=None,
        description="Human-readable selective disclosure / redaction note.",
    )
    attestations: list[BlockAttestation] = Field(
        default_factory=list,
        description="Multi-party co-attestations with dynamically verified signatures.",
    )


ForensicIssueType = Literal[
    "hash_mismatch",
    "creator_signature_invalid",
    "notary_signature_invalid",
    "broken_parent_link",
]


class ForensicFinding(BaseModel):
    """Per-block tamper forensic diagnostic entry."""

    block_index: int = Field(..., ge=0, description="Zero-based chain position of affected block.")
    issue_type: ForensicIssueType = Field(..., description="Specific cryptographic failure mode.")
    detail: str = Field(..., description="Human-readable explanation of the integrity anomaly.")


class ForensicsReport(BaseModel):
    """Structured Tamper Forensics X-Ray summary for the full ledger."""

    broken_indices: list[int] = Field(
        default_factory=list,
        description="Block indices that directly failed hash, signature, or linkage checks.",
    )
    downstream_impacted_indices: list[int] = Field(
        default_factory=list,
        description="Subsequent block indices whose ancestor trust is compromised.",
    )
    findings: list[ForensicFinding] = Field(
        default_factory=list,
        description="Detailed per-issue forensic breakdown across all inspected blocks.",
    )


class VerificationResponse(BaseModel):
    """Result returned after auditing the integrity of the provenance ledger."""

    is_valid: bool = Field(..., description="True when every block, link, and dual signature verifies.")
    chain_length: int = Field(..., ge=0, description="Total number of blocks evaluated.")
    blocks: list[LedgerBlock] = Field(
        default_factory=list,
        description="Ordered sequence of ledger blocks inspected.",
    )
    tampering_detected: bool = Field(
        ...,
        description="True if any hash mismatch, broken link, or signature failure was discovered.",
    )
    forensics: ForensicsReport = Field(
        default_factory=ForensicsReport,
        description="Tamper Forensics X-Ray report detailing broken and downstream blocks.",
    )


class ChainResponse(BaseModel):
    """Full provenance ledger chain and block count."""

    chain_length: int = Field(..., ge=0, description="Total number of blocks currently in the chain.")
    blocks: list[LedgerBlock] = Field(
        default_factory=list,
        description="Ordered list of blocks from genesis to latest.",
    )


class TamperRequest(BaseModel):
    """Development-only payload to mutate a block field and simulate tampering."""

    index: int = Field(..., ge=0, description="Zero-based index of the block to tamper with.")
    field: str = Field(..., min_length=1, max_length=64, description="LedgerBlock field name to overwrite.")
    new_value: str = Field(..., max_length=10_000, description="Replacement string value to inject.")


class SigningMetadata(BaseModel):
    """Server notary cryptographic algorithm and public key metadata for proof inspection."""

    algorithm: str = Field(..., description="Digital signature algorithm (Ed25519).")
    hash_algorithm: str = Field(..., description="Digest algorithm used for artifacts and blocks.")
    public_key_hex: str = Field(..., description="Raw 32-byte server notary Ed25519 public key in hex.")
    public_key_pem: str = Field(..., description="PEM-encoded server notary public key.")
    key_source: str = Field(..., description="Whether key came from 'env' or 'local_dev_key'.")


class ArtifactHashCheck(BaseModel):
    """Verification details for a block's recorded artifact_hash."""

    recorded_artifact_hash: str = Field(..., description="artifact_hash stored in the block.")
    is_valid_sha256_hex: bool = Field(
        ..., description="True if recorded_artifact_hash is a valid 64-char hex SHA-256 digest."
    )
    recomputed_artifact_hash: Optional[str] = Field(
        default=None,
        description="Recomputed SHA-256 artifact hash when original submission payload is available.",
    )
    matches_original_payload: Optional[bool] = Field(
        default=None,
        description="True when recorded_artifact_hash matches the recomputed submission hash.",
    )


class ProvenanceProofReceipt(BaseModel):
    """Self-contained verifiable provenance receipt for a specific ledger block."""

    receipt_version: str = Field(default="2.0", description="Receipt schema version.")
    issued_at: str = Field(..., description="UTC ISO-8601 timestamp when receipt was generated.")
    block_index: int = Field(..., ge=0, description="Requested block index.")
    block: LedgerBlock = Field(..., description="Recorded ledger block data.")
    expected_block_hash: str = Field(
        ..., description="Deterministically recomputed SHA-256 block hash."
    )
    creator_public_key: str = Field(
        ..., description="Creator Ed25519 public key hex bound to the block."
    )
    creator_signature_valid: bool = Field(
        ..., description="True if block creator_signature verifies against creator_public_key."
    )
    notary_signature_valid: bool = Field(
        ..., description="True if server notary signature_or_digest verifies."
    )
    dual_signature_valid: bool = Field(
        ..., description="True when both creator and notary Ed25519 signatures verify."
    )
    block_signature_valid: bool = Field(
        ..., description="Alias reflecting overall dual signature verification status."
    )
    previous_link_valid: bool = Field(
        ..., description="True if previous_hash matches GENESIS or prior block notary signature."
    )
    chain_valid: bool = Field(
        ..., description="Overall ledger validity across the full chain at lookup time."
    )
    tampering_detected: bool = Field(
        ..., description="True if tampering was detected anywhere in the chain at lookup time."
    )
    artifact_hash_check: ArtifactHashCheck = Field(
        ..., description="Integrity checks for the block's artifact_hash."
    )
    signing_metadata: SigningMetadata = Field(
        ..., description="Server notary public key and cryptographic metadata."
    )
    lineage: list[LedgerBlock] = Field(
        default_factory=list,
        description="Chronological derivation lineage leading up to this block.",
    )
    forensics: ForensicsReport = Field(
        default_factory=ForensicsReport,
        description="Tamper Forensics X-Ray report across the chain at lookup time.",
    )


class FileVerificationResponse(BaseModel):
    """Public file authenticity check result against the ProvenanceOS ledger."""

    status: Literal["VERIFIED", "UNVERIFIED / MODIFIED FILE"]
    verified: bool
    message: str
    computed_file_hash: str
    file_name: Optional[str] = None
    file_size: int = Field(..., ge=0)
    matched_block: Optional[LedgerBlock] = None
    creator_name: Optional[str] = None
    creator_id: Optional[str] = None
    creator_public_key: Optional[str] = None
    creator_signature_valid: Optional[bool] = None
    notary_signature_valid: Optional[bool] = None
    dual_signature_valid: Optional[bool] = None
    chain_valid: bool
    lineage: list[LedgerBlock] = Field(default_factory=list)


RedactedVerificationStatus = Literal[
    "FULL_MATCH",
    "PARTIAL_DISCLOSURE_VERIFIED",
    "MISMATCH_OR_TAMPERED",
]


class RedactedVerifyRequest(BaseModel):
    """Public request to verify full or selectively disclosed text against a ledger block."""

    original_or_disclosed_text: str = Field(
        ...,
        min_length=1,
        max_length=500_000,
        description="Full artifact text or disclosed snippet to verify.",
    )
    expected_artifact_hash: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Expected artifact_hash to look up when block_index is not provided.",
    )
    block_index: Optional[int] = Field(
        default=None,
        ge=0,
        description="Optional ledger block index to verify against.",
    )
    disclosed_only: bool = Field(
        default=False,
        description="When true, verify submitted lines/segments against stored segment digests.",
    )


class RedactedVerifyResponse(BaseModel):
    """Result of selective-disclosure or full-text verification."""

    status: RedactedVerificationStatus
    verified: bool
    message: str
    block_index: Optional[int] = None
    matched_block: Optional[LedgerBlock] = None
    computed_text_hash: str
    matched_segments_count: int = Field(default=0, ge=0)
    submitted_segments_count: int = Field(default=0, ge=0)
    redacted_sections: list[str] = Field(default_factory=list)
    redaction_note: Optional[str] = None
    dual_signature_valid: Optional[bool] = None
    chain_valid: bool = True


class ResetRequest(BaseModel):
    """Optional configuration when resetting the development ledger."""

    seed_demo: bool = Field(
        default=False,
        description="When true, populate sample human, AI-assisted, and follow-up blocks.",
    )


class ResetResponse(BaseModel):
    """Result returned after resetting or seeding the ledger."""

    message: str = Field(..., description="Summary of the reset operation.")
    seeded: bool = Field(..., description="True if demo artifacts were seeded after reset.")
    chain_length: int = Field(..., ge=0, description="Total number of blocks after reset.")
    blocks: list[LedgerBlock] = Field(
        default_factory=list,
        description="Ordered list of blocks present after reset.",
    )


class UserRegisterRequest(BaseModel):
    """Payload to register a new creator account and Ed25519 keypair."""

    name: str = Field(..., min_length=2, max_length=120, description="Creator display name.")
    email: str = Field(..., min_length=3, max_length=255, description="Unique account email.")
    password: str = Field(
        ..., min_length=8, max_length=72, description="Account password (max 72 UTF-8 bytes)."
    )


class UserLoginRequest(BaseModel):
    """Payload to authenticate an existing creator."""

    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=72)


class UserProfile(BaseModel):
    """Public creator identity and Ed25519 public key profile."""

    id: str
    name: str
    email: str
    created_at: str
    public_key_hex: str
    public_key_pem: str
    key_fingerprint: str
    key_status: Literal["active", "revoked"] = "active"


KeyStatus = Literal["active", "revoked"]


class CreatorKeySummary(BaseModel):
    """Non-secret lifecycle summary for an active or revoked creator Ed25519 key."""

    id: int
    public_key_hex: str
    public_key_pem: str
    key_fingerprint: str
    status: KeyStatus
    created_at: str
    rotated_at: Optional[str] = None
    revoked_at: Optional[str] = None


class AuthResponse(BaseModel):
    """JWT access token and authenticated creator profile."""

    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class ApiKeyCreateRequest(BaseModel):
    """Payload to generate a scoped developer API key."""

    name: str = Field(default="CLI / Integration Key", min_length=1, max_length=100)
    scopes: list[str] = Field(default_factory=lambda: ["artifacts:write", "ledger:read"])


class ApiKeySummary(BaseModel):
    """Non-secret metadata for an issued API key."""

    id: str
    name: str
    key_prefix: str
    scopes: list[str]
    created_at: str
    last_used_at: Optional[str] = None
    revoked: bool = False


class ApiKeyCreateResponse(BaseModel):
    """Response returned once when a new API key is generated."""

    id: str
    name: str
    key_prefix: str
    api_key: str = Field(..., description="Plaintext pos_live_... key shown only at creation.")
    scopes: list[str]
    created_at: str


class UserMeResponse(BaseModel):
    """Authenticated creator identity, Ed25519 key info, and issued API keys."""

    user: UserProfile
    api_keys: list[ApiKeySummary] = Field(default_factory=list)
    key_history: list[CreatorKeySummary] = Field(default_factory=list)


class KeyRotateResponse(BaseModel):
    """Result returned after rotating a creator's Ed25519 signing keypair."""

    message: str
    user: UserProfile
    previous_key_fingerprint: Optional[str] = None
    key_history: list[CreatorKeySummary] = Field(default_factory=list)


AuditAction = Literal[
    "auth_register",
    "auth_login",
    "api_key_created",
    "key_rotated",
    "artifact_minted",
    "batch_artifacts_minted",
    "block_attested",
    "file_verified",
    "redacted_verified",
    "receipt_verified",
    "bundle_verified",
    "dev_tamper",
    "dev_reset",
]


class AuditLogEntry(BaseModel):
    """Structured security and ledger audit log event."""

    id: int
    timestamp: str
    actor_email: Optional[str] = None
    action: str
    outcome: str
    metadata: dict[str, object] = Field(default_factory=dict)


class AuditLogListResponse(BaseModel):
    """Paginated read-only list of recent audit log events."""

    total_count: int = Field(..., ge=0)
    events: list[AuditLogEntry] = Field(default_factory=list)


class CreatorKeyPublicEntry(BaseModel):
    """Public creator key record exported in signed audit bundles."""

    user_id: str
    creator_name: str
    public_key_hex: str
    key_fingerprint: str
    status: KeyStatus
    created_at: str
    rotated_at: Optional[str] = None
    revoked_at: Optional[str] = None


class AuditBundleResponse(BaseModel):
    """Signed, timestamped Chain Audit Bundle export for external auditors."""

    bundle_version: str = "1.0"
    generated_at: str
    chain_length: int = Field(..., ge=0)
    is_valid: bool
    tampering_detected: bool
    forensics: ForensicsReport
    notary_signing_metadata: SigningMetadata
    creator_keys: list[CreatorKeyPublicEntry] = Field(default_factory=list)
    blocks: list[LedgerBlock] = Field(default_factory=list)
    recent_audit_events: list[AuditLogEntry] = Field(default_factory=list)
    bundle_sha256: str
    notary_bundle_signature: str


class ReceiptVerifyRequest(BaseModel):
    """Public request to verify an exported provenance proof receipt against the live ledger."""

    model_config = ConfigDict(extra="ignore")

    block_index: Optional[int] = Field(
        default=None, ge=0, description="Target block index claimed by the receipt."
    )
    block: LedgerBlock = Field(..., description="Block payload embedded in the proof receipt.")
    expected_block_hash: str = Field(
        ..., min_length=1, description="Claimed canonical SHA-256 block hash."
    )
    creator_signature: Optional[str] = Field(
        default=None,
        description="Optional top-level creator signature (defaults to block.creator_signature).",
    )
    signature_or_digest: Optional[str] = Field(
        default=None,
        description="Optional top-level notary signature (defaults to block.signature_or_digest).",
    )


class ReceiptVerifyResponse(BaseModel):
    """Verification verdict for an uploaded or pasted provenance proof receipt."""

    status: Literal["RECEIPT_VERIFIED", "MISMATCH_OR_TAMPERED"]
    verified: bool
    message: str
    block_index: int
    expected_block_hash_valid: bool
    creator_signature_valid: bool
    notary_signature_valid: bool
    matches_live_ledger: bool
    chain_valid: bool
    mismatches: list[str] = Field(default_factory=list)


class BatchUploadResponse(BaseModel):
    """Result returned after dual-signing a batch of binary files onto the ledger."""

    batch_id: str
    count: int = Field(..., ge=1)
    total_bytes: int = Field(..., ge=0)
    blocks: list[LedgerBlock] = Field(default_factory=list)


class LedgerSnapshotResponse(BaseModel):
    """Compact public summary of ledger integrity, artifact types, and creator key state."""

    chain_length: int = Field(..., ge=0)
    is_valid: bool
    tampering_detected: bool
    forensics: ForensicsReport
    text_blocks: int = Field(..., ge=0)
    file_blocks: int = Field(..., ge=0)
    authoring_breakdown: dict[str, int] = Field(default_factory=dict)
    active_creator_keys: int = Field(..., ge=0)
    revoked_creator_keys: int = Field(..., ge=0)
    latest_block_index: Optional[int] = None
    latest_artifact_hash: Optional[str] = None


class BundleVerifyRequest(BaseModel):
    """Public request to verify an exported signed Chain Audit Bundle JSON."""

    model_config = ConfigDict(extra="ignore")

    bundle_version: str = Field(default="1.0", max_length=32)
    generated_at: Optional[str] = Field(default=None, max_length=128)
    chain_length: Optional[int] = Field(default=None, ge=0)
    is_valid: Optional[bool] = None
    tampering_detected: Optional[bool] = None
    forensics: ForensicsReport
    notary_signing_metadata: SigningMetadata
    creator_keys: list[CreatorKeyPublicEntry] = Field(default_factory=list)
    blocks: list[LedgerBlock] = Field(default_factory=list)
    recent_audit_events: list[AuditLogEntry] = Field(default_factory=list)
    bundle_sha256: str = Field(..., min_length=1, max_length=128)
    notary_bundle_signature: str = Field(..., min_length=1, max_length=512)


class BundleVerifyResponse(BaseModel):
    """Per-check cryptographic verification verdict for an exported Chain Audit Bundle."""

    status: Literal["BUNDLE_VERIFIED", "MISMATCH_OR_TAMPERED"]
    verified: bool
    message: str
    bundle_version: str
    generated_at: Optional[str] = None
    chain_length: int
    bundle_sha256_valid: bool
    notary_signature_valid: bool
    notary_key_matches_server: bool
    blocks_signature_valid: bool
    block_count_matches: bool
    bundle_chain_clean: bool
    computed_bundle_sha256: str
    claimed_bundle_sha256: str
    mismatches: list[str] = Field(default_factory=list)
