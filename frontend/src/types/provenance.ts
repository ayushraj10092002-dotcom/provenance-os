export type AuthoringMode = 'human' | 'ai_assisted' | 'unverified'
export type ArtifactType = 'text' | 'file'
export type AttestationRole = 'reviewer' | 'co_author' | 'notary_witness'

export interface AttestationCreateRequest {
  attestation_role: AttestationRole
  note?: string | null
}

export interface BlockAttestation {
  id: number
  block_index: number
  attester_user_id: string
  attester_name: string
  attester_email: string
  attester_public_key: string
  attester_key_fingerprint: string
  attestation_role: AttestationRole
  note: string | null
  signature_hex: string
  created_at: string
  signature_valid: boolean
}

export interface ArtifactCreateRequest {
  title: string
  content: string
  authoring_mode: AuthoringMode
  parent_hash?: string | null
  notes?: string | null
  disclosed_segments?: string[] | null
  redacted_sections?: string[] | null
  redaction_note?: string | null
  creator_name?: string
}

export interface FileUploadPayload {
  file: File
  title?: string
  authoring_mode: AuthoringMode
  parent_hash?: string | null
  notes?: string | null
}

export interface BatchFileUploadPayload {
  files: File[]
  authoring_mode: AuthoringMode
  title_prefix?: string | null
  notes?: string | null
}

export interface BatchUploadResponse {
  batch_id: string
  count: number
  total_bytes: number
  blocks: LedgerBlock[]
}

export interface LedgerSnapshotResponse {
  chain_length: number
  is_valid: boolean
  tampering_detected: boolean
  forensics: ForensicsReport
  text_blocks: number
  file_blocks: number
  authoring_breakdown: Record<string, number>
  active_creator_keys: number
  revoked_creator_keys: number
  latest_block_index: number | null
  latest_artifact_hash: string | null
}

export interface LedgerBlock {
  index: number
  timestamp: string
  artifact_hash: string
  previous_hash: string
  authoring_mode: AuthoringMode
  creator_id: string
  creator_name: string
  creator_public_key: string
  creator_signature: string
  signature_or_digest: string
  artifact_type: ArtifactType
  title?: string | null
  content?: string | null
  file_name?: string | null
  file_size?: number | null
  mime_type?: string | null
  notes?: string | null
  parent_hash?: string | null
  disclosed_segments?: string[]
  redacted_sections?: string[]
  segment_hashes?: string[]
  redaction_note?: string | null
  attestations?: BlockAttestation[]
}

export type ForensicIssueType =
  | 'hash_mismatch'
  | 'creator_signature_invalid'
  | 'notary_signature_invalid'
  | 'broken_parent_link'

export interface ForensicFinding {
  block_index: number
  issue_type: ForensicIssueType
  detail: string
}

export interface ForensicsReport {
  broken_indices: number[]
  downstream_impacted_indices: number[]
  findings: ForensicFinding[]
}

export interface ChainResponse {
  chain_length: number
  blocks: LedgerBlock[]
}

export interface VerificationResponse {
  is_valid: boolean
  chain_length: number
  blocks: LedgerBlock[]
  tampering_detected: boolean
  forensics: ForensicsReport
}

export interface TamperRequest {
  index: number
  field: string
  new_value: string
}

export interface HealthResponse {
  status: string
  service: string
  version?: string
}

export interface SigningMetadata {
  algorithm: string
  hash_algorithm: string
  public_key_hex: string
  public_key_pem: string
  key_source: string
}

export interface ArtifactHashCheck {
  recorded_artifact_hash: string
  is_valid_sha256_hex: boolean
  recomputed_artifact_hash: string | null
  matches_original_payload: boolean | null
}

export interface ProvenanceProofReceipt {
  receipt_version: string
  issued_at: string
  block_index: number
  block: LedgerBlock
  expected_block_hash: string
  creator_public_key: string
  creator_signature_valid: boolean
  notary_signature_valid: boolean
  dual_signature_valid: boolean
  block_signature_valid: boolean
  previous_link_valid: boolean
  chain_valid: boolean
  tampering_detected: boolean
  artifact_hash_check: ArtifactHashCheck
  signing_metadata: SigningMetadata
  lineage: LedgerBlock[]
  forensics: ForensicsReport
}

export interface FileVerificationResponse {
  status: 'VERIFIED' | 'UNVERIFIED / MODIFIED FILE'
  verified: boolean
  message: string
  computed_file_hash: string
  file_name: string | null
  file_size: number
  matched_block: LedgerBlock | null
  creator_name: string | null
  creator_id: string | null
  creator_public_key: string | null
  creator_signature_valid: boolean | null
  notary_signature_valid: boolean | null
  dual_signature_valid: boolean | null
  chain_valid: boolean
  lineage: LedgerBlock[]
}

export type RedactedVerificationStatus =
  | 'FULL_MATCH'
  | 'PARTIAL_DISCLOSURE_VERIFIED'
  | 'MISMATCH_OR_TAMPERED'

export interface RedactedVerifyRequest {
  original_or_disclosed_text: string
  expected_artifact_hash?: string | null
  block_index?: number | null
  disclosed_only: boolean
}

export interface RedactedVerifyResponse {
  status: RedactedVerificationStatus
  verified: boolean
  message: string
  block_index: number | null
  matched_block: LedgerBlock | null
  computed_text_hash: string
  matched_segments_count: number
  submitted_segments_count: number
  redacted_sections: string[]
  redaction_note: string | null
  dual_signature_valid: boolean | null
  chain_valid: boolean
}

export interface ResetResponse {
  message: string
  seeded: boolean
  chain_length: number
  blocks: LedgerBlock[]
}

export type KeyStatus = 'active' | 'revoked'

export interface UserProfile {
  id: string
  name: string
  email: string
  created_at: string
  public_key_hex: string
  public_key_pem: string
  key_fingerprint: string
  key_status?: KeyStatus
}

export interface CreatorKeySummary {
  id: number
  public_key_hex: string
  public_key_pem: string
  key_fingerprint: string
  status: KeyStatus
  created_at: string
  rotated_at: string | null
  revoked_at: string | null
}

export interface AuthResponse {
  access_token: string
  token_type: string
  user: UserProfile
}

export interface UserRegisterRequest {
  name: string
  email: string
  password: string
}

export interface UserLoginRequest {
  email: string
  password: string
}

export interface ApiKeySummary {
  id: string
  name: string
  key_prefix: string
  scopes: string[]
  created_at: string
  last_used_at: string | null
  revoked: boolean
}

export interface ApiKeyCreateRequest {
  name: string
  scopes?: string[]
}

export interface ApiKeyCreateResponse {
  id: string
  name: string
  key_prefix: string
  api_key: string
  scopes: string[]
  created_at: string
}

export interface UserMeResponse {
  user: UserProfile
  api_keys: ApiKeySummary[]
  key_history: CreatorKeySummary[]
}

export interface KeyRotateResponse {
  message: string
  user: UserProfile
  previous_key_fingerprint: string | null
  key_history: CreatorKeySummary[]
}

export interface AuditLogEntry {
  id: number
  timestamp: string
  actor_email: string | null
  action: string
  outcome: string
  metadata: Record<string, unknown>
}

export interface AuditLogListResponse {
  total_count: number
  events: AuditLogEntry[]
}

export interface CreatorKeyPublicEntry {
  user_id: string
  creator_name: string
  public_key_hex: string
  key_fingerprint: string
  status: KeyStatus
  created_at: string
  rotated_at: string | null
  revoked_at: string | null
}

export interface AuditBundleResponse {
  bundle_version: string
  generated_at: string
  chain_length: number
  is_valid: boolean
  tampering_detected: boolean
  forensics: ForensicsReport
  notary_signing_metadata: SigningMetadata
  creator_keys: CreatorKeyPublicEntry[]
  blocks: LedgerBlock[]
  recent_audit_events: AuditLogEntry[]
  bundle_sha256: string
  notary_bundle_signature: string
}

export interface ReceiptVerifyResponse {
  status: 'RECEIPT_VERIFIED' | 'MISMATCH_OR_TAMPERED'
  verified: boolean
  message: string
  block_index: number
  expected_block_hash_valid: boolean
  creator_signature_valid: boolean
  notary_signature_valid: boolean
  matches_live_ledger: boolean
  chain_valid: boolean
  mismatches: string[]
}

export interface BundleVerifyResponse {
  status: 'BUNDLE_VERIFIED' | 'MISMATCH_OR_TAMPERED'
  verified: boolean
  message: string
  bundle_version: string
  generated_at: string | null
  chain_length: number
  bundle_sha256_valid: boolean
  notary_signature_valid: boolean
  notary_key_matches_server: boolean
  blocks_signature_valid: boolean
  block_count_matches: boolean
  bundle_chain_clean: boolean
  computed_bundle_sha256: string
  claimed_bundle_sha256: string
  mismatches: string[]
}
