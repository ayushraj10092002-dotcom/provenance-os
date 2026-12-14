import { useState, type FormEvent } from 'react'
import type {
  ForensicIssueType,
  LedgerBlock,
  TamperRequest,
  VerificationResponse,
} from '../types/provenance'

const TAMPER_FIELDS = [
  { value: 'creator_name', label: 'creator_name', defaultValue: 'Mallory' },
  { value: 'content', label: 'content (text)', defaultValue: 'Silently altered text payload' },
  { value: 'artifact_hash', label: 'artifact_hash', defaultValue: 'deadbeef00000000' },
  { value: 'previous_hash', label: 'previous_hash', defaultValue: 'BROKEN_LINK' },
  { value: 'creator_signature', label: 'creator_signature', defaultValue: '00'.repeat(64) },
  { value: 'signature_or_digest', label: 'signature_or_digest', defaultValue: '00'.repeat(64) },
  { value: 'authoring_mode', label: 'authoring_mode', defaultValue: 'unverified' },
  { value: 'timestamp', label: 'timestamp', defaultValue: '1999-01-01T00:00:00+00:00' },
  { value: 'index', label: 'index', defaultValue: '99' },
] as const

const ISSUE_LABELS: Record<ForensicIssueType, string> = {
  hash_mismatch: 'hash_mismatch',
  creator_signature_invalid: 'creator_signature_invalid',
  notary_signature_invalid: 'notary_signature_invalid',
  broken_parent_link: 'broken_parent_link',
}

interface VerificationBarProps {
  blocks: LedgerBlock[]
  verification: VerificationResponse | null
  isAuthenticated: boolean
  isVerifying: boolean
  isTampering: boolean
  lastTamper: TamperRequest | null
  errorMessage: string | null
  onVerify: () => Promise<void>
  onTamper: (payload: TamperRequest) => Promise<void>
}

export function VerificationBar({
  blocks,
  verification,
  isAuthenticated,
  isVerifying,
  isTampering,
  lastTamper,
  errorMessage,
  onVerify,
  onTamper,
}: VerificationBarProps) {
  const [selectedIndex, setSelectedIndex] = useState<number>(0)
  const [selectedField, setSelectedField] = useState<string>(TAMPER_FIELDS[0].value)
  const [newValue, setNewValue] = useState<string>(TAMPER_FIELDS[0].defaultValue)

  const effectiveIndex =
    blocks.length > 0 ? Math.min(selectedIndex, blocks.length - 1) : 0

  function handleFieldChange(fieldValue: string) {
    setSelectedField(fieldValue)
    const preset = TAMPER_FIELDS.find((item) => item.value === fieldValue)
    if (preset) {
      setNewValue(preset.defaultValue)
    }
  }

  async function handleTamperSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (blocks.length === 0) return
    await onTamper({
      index: effectiveIndex,
      field: selectedField,
      new_value: newValue,
    })
  }

  const hasBlocks = blocks.length > 0
  const isValid = verification?.is_valid ?? true
  const tamperingDetected = verification?.tampering_detected ?? false
  const forensics = verification?.forensics

  const bannerStyles = !verification
    ? 'border-slate-200 bg-white shadow-sm'
    : tamperingDetected || !isValid
      ? 'border-rose-300 bg-rose-50/75 shadow-sm'
      : 'border-emerald-200 bg-emerald-50/60 shadow-sm'

  const statusPill = !verification
    ? { label: '⏳ Awaiting Audit', classes: 'border-slate-200 bg-white text-slate-700' }
    : tamperingDetected || !isValid
      ? { label: '🚨 TAMPERING DETECTED', classes: 'border-rose-300 bg-white text-rose-700' }
      : {
          label: hasBlocks ? '✅ CHAIN VERIFIED' : '✨ EMPTY GENESIS STATE',
          classes: 'border-emerald-300 bg-white text-emerald-700',
        }

  return (
    <section className="space-y-4">
      <div className={`rounded-2xl border p-5 transition-colors ${bannerStyles}`}>
        <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
          <div className="flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-semibold tracking-wider ${statusPill.classes}`}
              >
                {statusPill.label}
              </span>
              <span className="font-mono text-xs text-slate-600">
                chain_length:{' '}
                <strong className="text-slate-900">
                  {verification?.chain_length ?? blocks.length}
                </strong>
              </span>
              <span className="font-mono text-xs text-slate-600">
                is_valid:{' '}
                <strong className={isValid ? 'text-emerald-700' : 'text-rose-700'}>
                  {verification ? String(verification.is_valid) : '—'}
                </strong>
              </span>
              <span className="font-mono text-xs text-slate-600">
                tampering_detected:{' '}
                <strong className={tamperingDetected ? 'text-rose-700' : 'text-slate-900'}>
                  {verification ? String(verification.tampering_detected) : '—'}
                </strong>
              </span>
            </div>

            <p className="text-sm text-slate-700">
              {!verification
                ? 'Run a cryptographic audit to verify sequential indices, previous_hash links, and dual Ed25519 signatures.'
                : tamperingDetected || !isValid
                  ? 'Tamper Forensics X-Ray pinpointed cryptographic integrity violations below:'
                  : hasBlocks
                    ? 'All blocks passed sequential index, previous_hash linkage, recomputed SHA-256 hash, and dual Ed25519 signature checks.'
                    : 'No artifacts recorded yet. Mint a genesis block in the Artifact Composer to begin the chain.'}
            </p>

            {forensics && (tamperingDetected || !isValid) && (
              <div className="space-y-2 rounded-xl border border-rose-200 bg-white p-3.5 shadow-xs">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-semibold uppercase tracking-wider text-rose-700">
                    🧬 Forensics X-Ray
                  </span>
                  <span className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[11px] text-rose-700">
                    broken_indices: [
                    {forensics.broken_indices.map((i) => `#${i}`).join(', ') || 'none'}]
                  </span>
                  <span className="rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-800">
                    downstream_impacted: [
                    {forensics.downstream_impacted_indices.map((i) => `#${i}`).join(', ') || 'none'}
                    ]
                  </span>
                </div>

                {forensics.findings.length > 0 && (
                  <ul className="space-y-1.5">
                    {forensics.findings.map((finding, idx) => (
                      <li
                        key={`${finding.block_index}-${finding.issue_type}-${idx}`}
                        className="flex flex-wrap items-center gap-2 text-xs text-slate-700"
                      >
                        <span className="rounded bg-rose-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-rose-800">
                          Block #{finding.block_index}
                        </span>
                        <span className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[11px] text-rose-700">
                          {ISSUE_LABELS[finding.issue_type] ?? finding.issue_type}
                        </span>
                        <span className="text-slate-600">{finding.detail}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {lastTamper && tamperingDetected && (
              <p className="font-mono text-xs text-rose-700">
                Last injected tamper: block #{lastTamper.index} ({lastTamper.field}=&quot;
                {lastTamper.new_value}&quot;).
              </p>
            )}
          </div>

          <button
            type="button"
            onClick={() => void onVerify()}
            disabled={isVerifying}
            className="inline-flex shrink-0 items-center justify-center rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isVerifying ? 'Verifying Chain...' : '🔍 Verify Chain'}
          </button>
        </div>
      </div>

      <form
        onSubmit={(e) => void handleTamperSubmit(e)}
        className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <div className="shrink-0">
            <p className="text-xs font-semibold uppercase tracking-wider text-rose-700">
              🧪 Dev Tamper Simulator
            </p>
            <p className="text-xs text-slate-500">
              {isAuthenticated
                ? 'Mutates SQLite block row (requires DEV_MODE=true)'
                : 'Sign in to run authenticated dev tamper tests'}
            </p>
          </div>

          <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-3">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600">Block Index</span>
              <select
                value={effectiveIndex}
                onChange={(e) => setSelectedIndex(Number(e.target.value))}
                disabled={!hasBlocks || isTampering}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus:border-rose-400 focus:bg-white focus:outline-none disabled:opacity-50"
              >
                {hasBlocks ? (
                  blocks.map((block) => (
                    <option key={block.index} value={block.index}>
                      #{block.index} ({block.creator_name})
                    </option>
                  ))
                ) : (
                  <option value={0}>No blocks</option>
                )}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600">Target Field</span>
              <select
                value={selectedField}
                onChange={(e) => handleFieldChange(e.target.value)}
                disabled={!hasBlocks || isTampering}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus:border-rose-400 focus:bg-white focus:outline-none disabled:opacity-50"
              >
                {TAMPER_FIELDS.map((field) => (
                  <option key={field.value} value={field.value}>
                    {field.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600">Injected Value</span>
              {selectedField === 'authoring_mode' ? (
                <select
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  disabled={!hasBlocks || isTampering}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus:border-rose-400 focus:bg-white focus:outline-none disabled:opacity-50"
                >
                  <option value="human">human</option>
                  <option value="ai_assisted">ai_assisted</option>
                  <option value="unverified">unverified</option>
                </select>
              ) : (
                <input
                  type="text"
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  disabled={!hasBlocks || isTampering}
                  placeholder="Tampered value"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus:border-rose-400 focus:bg-white focus:outline-none disabled:opacity-50"
                />
              )}
            </label>
          </div>

          <button
            type="submit"
            disabled={!hasBlocks || isTampering || !isAuthenticated}
            className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-300 bg-rose-50 px-4 py-2 text-xs font-semibold uppercase tracking-wide text-rose-700 transition hover:bg-rose-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isTampering ? 'Tampering...' : 'Simulate Tamper'}
          </button>
        </div>

        {errorMessage && (
          <p className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
            {errorMessage}
          </p>
        )}
      </form>
    </section>
  )
}
