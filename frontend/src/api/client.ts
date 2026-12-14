import type {
  ApiKeyCreateRequest,
  ApiKeyCreateResponse,
  ArtifactCreateRequest,
  AttestationCreateRequest,
  AuditBundleResponse,
  AuditLogListResponse,
  AuthResponse,
  BatchFileUploadPayload,
  BatchUploadResponse,
  BlockAttestation,
  BundleVerifyResponse,
  ChainResponse,
  FileUploadPayload,
  FileVerificationResponse,
  HealthResponse,
  KeyRotateResponse,
  LedgerBlock,
  LedgerSnapshotResponse,
  ProvenanceProofReceipt,
  ReceiptVerifyResponse,
  RedactedVerifyRequest,
  RedactedVerifyResponse,
  ResetResponse,
  TamperRequest,
  UserLoginRequest,
  UserMeResponse,
  UserRegisterRequest,
  VerificationResponse,
} from '../types/provenance'

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'
const JWT_STORAGE_KEY = 'provenance_jwt_token'

function resolveSafeApiBaseUrl(rawUrl: string | undefined): string {
  const candidate = rawUrl?.trim().replace(/\/+$/, '')
  if (!candidate) return DEFAULT_API_BASE_URL
  if (/^\/(?!\/)/.test(candidate)) {
    return candidate
  }
  try {
    const parsed = new URL(candidate)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return candidate
    }
  } catch {
    // Reject malformed or non-http(s) API base URLs (e.g., javascript:).
  }
  return DEFAULT_API_BASE_URL
}

export const API_BASE_URL = resolveSafeApiBaseUrl(
  import.meta.env.VITE_API_BASE_URL as string | undefined
)

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(JWT_STORAGE_KEY)
  } catch {
    return null
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      localStorage.setItem(JWT_STORAGE_KEY, token)
    } else {
      localStorage.removeItem(JWT_STORAGE_KEY)
    }
  } catch {
    // Ignore storage failures in restricted contexts.
  }
}

interface FastApiValidationDetail {
  loc?: Array<string | number>
  msg?: string
}

async function parseErrorMessage(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json()
    if (body && typeof body === 'object' && 'detail' in body) {
      const detail = (body as { detail: unknown }).detail
      if (typeof detail === 'string') {
        return detail
      }
      if (Array.isArray(detail)) {
        const messages = detail
          .map((item: FastApiValidationDetail) => {
            const path = item.loc?.slice(1).join('.')
            return path && item.msg ? `${path}: ${item.msg}` : item.msg
          })
          .filter(Boolean)
        if (messages.length > 0) {
          return messages.join('; ')
        }
      }
    }
  } catch {
    // Fall back to HTTP status text when body is not JSON.
  }
  return `Request failed (${response.status} ${response.statusText || 'Error'})`
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  options?: { authenticated?: boolean },
): Promise<T> {
  const isFormData = init?.body instanceof FormData
  const headers: Record<string, string> = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
    ...(init?.headers as Record<string, string> | undefined),
  }

  if (options?.authenticated) {
    const token = getStoredToken()
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
  }

  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers,
    })
  } catch {
    throw new Error(
      `Unable to reach ProvenanceOS backend at ${API_BASE_URL}. Confirm the FastAPI server is running.`,
    )
  }

  if (!response.ok) {
    throw new Error(await parseErrorMessage(response))
  }

  return (await response.json()) as T
}

export function checkHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/health')
}

export function fetchChain(): Promise<ChainResponse> {
  return requestJson<ChainResponse>('/chain')
}

export function verifyChain(): Promise<VerificationResponse> {
  return requestJson<VerificationResponse>('/verify')
}

export function fetchProof(blockIndex: number): Promise<ProvenanceProofReceipt> {
  return requestJson<ProvenanceProofReceipt>(`/proof/${blockIndex}`)
}

export function registerCreator(payload: UserRegisterRequest): Promise<AuthResponse> {
  return requestJson<AuthResponse>('/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function loginCreator(payload: UserLoginRequest): Promise<AuthResponse> {
  return requestJson<AuthResponse>('/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function fetchMe(): Promise<UserMeResponse> {
  return requestJson<UserMeResponse>('/auth/me', undefined, { authenticated: true })
}

export function createApiKey(payload: ApiKeyCreateRequest): Promise<ApiKeyCreateResponse> {
  return requestJson<ApiKeyCreateResponse>(
    '/auth/api-keys',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    { authenticated: true },
  )
}

export function rotateCreatorKey(): Promise<KeyRotateResponse> {
  return requestJson<KeyRotateResponse>(
    '/auth/rotate-key',
    {
      method: 'POST',
    },
    { authenticated: true },
  )
}

export function fetchAuditLogs(limit = 50): Promise<AuditLogListResponse> {
  return requestJson<AuditLogListResponse>(`/audit?limit=${limit}`)
}

export function fetchAuditBundle(): Promise<AuditBundleResponse> {
  return requestJson<AuditBundleResponse>('/audit/bundle')
}

export function attestBlock(
  blockIndex: number,
  payload: AttestationCreateRequest,
): Promise<BlockAttestation> {
  return requestJson<BlockAttestation>(
    `/artifacts/${blockIndex}/attest`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    { authenticated: true },
  )
}

export function createArtifact(payload: ArtifactCreateRequest): Promise<LedgerBlock> {
  return requestJson<LedgerBlock>(
    '/artifacts',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    { authenticated: true },
  )
}

export function uploadFileArtifact(payload: FileUploadPayload): Promise<LedgerBlock> {
  const form = new FormData()
  form.append('file', payload.file)
  form.append('authoring_mode', payload.authoring_mode)
  if (payload.title?.trim()) {
    form.append('title', payload.title.trim())
  }
  if (payload.parent_hash?.trim()) {
    form.append('parent_hash', payload.parent_hash.trim())
  }
  if (payload.notes?.trim()) {
    form.append('notes', payload.notes.trim())
  }
  return requestJson<LedgerBlock>(
    '/artifacts/upload',
    {
      method: 'POST',
      body: form,
    },
    { authenticated: true },
  )
}

export function uploadBatchFileArtifacts(
  payload: BatchFileUploadPayload,
): Promise<BatchUploadResponse> {
  const form = new FormData()
  for (const file of payload.files) {
    form.append('files', file)
  }
  form.append('authoring_mode', payload.authoring_mode)
  if (payload.title_prefix?.trim()) {
    form.append('title_prefix', payload.title_prefix.trim())
  }
  if (payload.notes?.trim()) {
    form.append('notes', payload.notes.trim())
  }
  return requestJson<BatchUploadResponse>(
    '/artifacts/batch-upload',
    {
      method: 'POST',
      body: form,
    },
    { authenticated: true },
  )
}

export function fetchSnapshot(): Promise<LedgerSnapshotResponse> {
  return requestJson<LedgerSnapshotResponse>('/snapshot')
}

export function verifyUploadedFile(
  file: File,
  blockIndex?: number | null,
): Promise<FileVerificationResponse> {
  const form = new FormData()
  form.append('file', file)
  if (blockIndex !== null && blockIndex !== undefined) {
    form.append('block_index', String(blockIndex))
  }
  return requestJson<FileVerificationResponse>('/verify/file', {
    method: 'POST',
    body: form,
  })
}

export function verifyRedactedText(
  payload: RedactedVerifyRequest,
): Promise<RedactedVerifyResponse> {
  return requestJson<RedactedVerifyResponse>('/verify/redacted', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function verifyProofReceipt(receiptPayload: unknown): Promise<ReceiptVerifyResponse> {
  return requestJson<ReceiptVerifyResponse>('/verify/receipt', {
    method: 'POST',
    body: JSON.stringify(receiptPayload),
  })
}

export function verifyAuditBundle(bundlePayload: unknown): Promise<BundleVerifyResponse> {
  return requestJson<BundleVerifyResponse>('/verify/bundle', {
    method: 'POST',
    body: JSON.stringify(bundlePayload),
  })
}

export function tamperBlock(payload: TamperRequest): Promise<LedgerBlock> {
  return requestJson<LedgerBlock>(
    '/dev/tamper',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    { authenticated: true },
  )
}

export function resetLedger(seedDemo = false): Promise<ResetResponse> {
  return requestJson<ResetResponse>(
    '/dev/reset',
    {
      method: 'POST',
      body: JSON.stringify({ seed_demo: seedDemo }),
    },
    { authenticated: true },
  )
}
