import { useEffect, useState, type FormEvent } from 'react'
import { API_BASE_URL, createApiKey, rotateCreatorKey } from '../api/client'
import type {
  ApiKeyCreateResponse,
  ApiKeySummary,
  CreatorKeySummary,
  UserProfile,
} from '../types/provenance'

interface SecurityVaultModalProps {
  isOpen: boolean
  user: UserProfile | null
  apiKeys: ApiKeySummary[]
  keyHistory: CreatorKeySummary[]
  onClose: () => void
  onApiKeyCreated: () => Promise<void>
  onKeyRotated: () => Promise<void>
}

export function SecurityVaultModal({
  isOpen,
  user,
  apiKeys,
  keyHistory,
  onClose,
  onApiKeyCreated,
  onKeyRotated,
}: SecurityVaultModalProps) {
  const [keyName, setKeyName] = useState('CLI / CI Integration')
  const [isCreating, setIsCreating] = useState(false)
  const [isRotating, setIsRotating] = useState(false)
  const [createdKey, setCreatedKey] = useState<ApiKeyCreateResponse | null>(null)
  const [rotationNotice, setRotationNotice] = useState<string | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [copiedId, setCopiedId] = useState<string | null>(null)

  useEffect(() => {
    if (!isOpen) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isOpen, onClose])

  if (!isOpen || !user) {
    return null
  }

  async function handleCopy(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value)
      setCopiedId(id)
      setTimeout(() => setCopiedId(null), 1500)
    } catch {
      // Ignore clipboard failures in restricted contexts.
    }
  }

  async function handleGenerateKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setIsCreating(true)
    setErrorMessage(null)
    try {
      const created = await createApiKey({
        name: keyName.trim() || 'CLI Key',
        scopes: ['artifacts:write', 'ledger:read'],
      })
      setCreatedKey(created)
      await onApiKeyCreated()
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to generate API key.')
    } finally {
      setIsCreating(false)
    }
  }

  async function handleRotateKey() {
    setIsRotating(true)
    setErrorMessage(null)
    setRotationNotice(null)
    try {
      const res = await rotateCreatorKey()
      setRotationNotice(
        `${res.message} New FP: ${res.user.key_fingerprint.slice(0, 12)}…`,
      )
      await onKeyRotated()
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Key rotation failed.')
    } finally {
      setIsRotating(false)
    }
  }

  const activeStatus = user.key_status ?? 'active'

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-modal-title"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-6 py-4">
          <div>
            <h3 id="vault-modal-title" className="text-base font-semibold text-slate-900">
              🔑 Security Vault, Key Rotation &amp; API Keys
            </h3>
            <p className="text-xs text-slate-500">
              {user.name} ({user.email}) — Personal Ed25519 Identity
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
          >
            Close
          </button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-emerald-700">
                  Personal Ed25519 Public Key
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                    activeStatus === 'active'
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                      : 'border-rose-200 bg-rose-50 text-rose-700'
                  }`}
                >
                  {activeStatus}
                </span>
              </div>
              <button
                type="button"
                onClick={() => void handleRotateKey()}
                disabled={isRotating}
                className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1 text-xs font-semibold text-amber-800 transition hover:bg-amber-100 disabled:opacity-50"
              >
                {isRotating ? 'Rotating Keypair...' : '🔄 Rotate Ed25519 Keypair'}
              </button>
            </div>

            {rotationNotice && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
                {rotationNotice}
              </div>
            )}

            <div>
              <div className="flex items-center justify-between text-xs text-slate-600">
                <span>Key Fingerprint (SHA-256)</span>
                <button
                  type="button"
                  onClick={() => void handleCopy('fp', user.key_fingerprint)}
                  className="text-[11px] font-medium text-emerald-700 hover:text-emerald-800"
                >
                  {copiedId === 'fp' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="mt-1 break-all rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-800">
                {user.key_fingerprint}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs text-slate-600">
                <span>Public Key (Hex)</span>
                <button
                  type="button"
                  onClick={() => void handleCopy('hex', user.public_key_hex)}
                  className="text-[11px] font-medium text-emerald-700 hover:text-emerald-800"
                >
                  {copiedId === 'hex' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <div className="mt-1 break-all rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-800">
                {user.public_key_hex}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs text-slate-600">
                <span>Public Key (PEM)</span>
                <button
                  type="button"
                  onClick={() => void handleCopy('pem', user.public_key_pem)}
                  className="text-[11px] font-medium text-emerald-700 hover:text-emerald-800"
                >
                  {copiedId === 'pem' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="mt-1 overflow-x-auto rounded-lg border border-slate-200 bg-white px-2.5 py-2 font-mono text-[11px] text-slate-700">
                {user.public_key_pem}
              </pre>
            </div>

            {keyHistory.length > 0 && (
              <div className="border-t border-slate-200 pt-3">
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Key Lifecycle History ({keyHistory.length})
                </div>
                <div className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white">
                  {keyHistory.map((item) => (
                    <div
                      key={item.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11px]"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-mono text-slate-800">
                          FP: {item.key_fingerprint}
                        </div>
                        <div className="font-mono text-[10px] text-slate-500">
                          Created: {new Date(item.created_at).toLocaleString()}
                          {item.revoked_at
                            ? ` • Revoked: ${new Date(item.revoked_at).toLocaleString()}`
                            : ''}
                        </div>
                      </div>
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                          item.status === 'active'
                            ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                            : 'border-amber-200 bg-amber-50 text-amber-800'
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4">
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-indigo-700">
                Developer API Keys (X-API-Key)
              </h4>
              <p className="mt-0.5 text-xs text-slate-600">
                Stored as SHA-256 hashes in SQLite. Authenticate CLI tools via{' '}
                <code className="rounded bg-slate-200/70 px-1 font-mono text-slate-800">
                  X-API-Key
                </code>
                .
              </p>
            </div>

            <form
              onSubmit={(e) => void handleGenerateKey(e)}
              className="flex flex-col gap-2 sm:flex-row"
            >
              <input
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="API key label"
                required
                className="flex-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/15"
              />
              <button
                type="submit"
                disabled={isCreating}
                className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-50"
              >
                {isCreating ? 'Generating...' : 'Generate pos_live_ Key'}
              </button>
            </form>

            {errorMessage && (
              <p className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                {errorMessage}
              </p>
            )}

            {createdKey && (
              <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/70 p-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-emerald-800">
                    New API Key Created (copy now — shown once)
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopy('new-key', createdKey.api_key)}
                    className="rounded-md border border-emerald-300 bg-white px-2 py-0.5 text-[11px] font-medium text-emerald-700 hover:bg-emerald-50"
                  >
                    {copiedId === 'new-key' ? 'Copied!' : 'Copy Key'}
                  </button>
                </div>
                <div className="break-all rounded-lg border border-emerald-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-emerald-800">
                  {createdKey.api_key}
                </div>
                <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[10px] text-slate-600">
                  {`curl -X POST ${API_BASE_URL}/artifacts -H "X-API-Key: ${createdKey.api_key}" -H "Content-Type: application/json" -d '{"title":"CLI Artifact","content":"Signed via API key","authoring_mode":"human"}'`}
                </pre>
              </div>
            )}

            {apiKeys.length > 0 ? (
              <div className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white">
                {apiKeys.map((item) => (
                  <div
                    key={item.id}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs"
                  >
                    <div>
                      <div className="font-medium text-slate-800">{item.name}</div>
                      <div className="font-mono text-[11px] text-slate-500">
                        {item.key_prefix}•••••••• • scopes: {item.scopes.join(', ')}
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      {item.last_used_at ? 'Used recently' : 'Unused'}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500">No API keys issued yet.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
