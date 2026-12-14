import type { LedgerSnapshotResponse, SigningMetadata, VerificationResponse } from '../types/provenance'
import { CopyButton } from './CopyButton'

interface LiveIntegrityHeroProps {
  verification: VerificationResponse | null
  snapshot: LedgerSnapshotResponse | null
  notaryMeta: SigningMetadata | null
  notaryFingerprint: string | null
  isVerifying: boolean
  isLoading: boolean
  onVerifyChain: () => void
  onFocusBlock: (blockIndex: number) => void
  onOpenVerifyModal: () => void
  onOpenAuditModal: () => void
}

export function LiveIntegrityHero({
  verification,
  snapshot,
  notaryMeta,
  notaryFingerprint,
  isVerifying,
  isLoading,
  onVerifyChain,
  onFocusBlock,
  onOpenVerifyModal,
  onOpenAuditModal,
}: LiveIntegrityHeroProps) {
  const chainLength = snapshot?.chain_length ?? verification?.chain_length ?? 0
  const tampered = Boolean(verification?.tampering_detected)
  const isValid = verification ? verification.is_valid && !verification.tampering_detected : null
  const brokenIndices = verification?.forensics.broken_indices ?? []
  const brokenCount = brokenIndices.length
  const impactedCount = verification?.forensics.downstream_impacted_indices.length ?? 0
  const firstBrokenIndex = brokenIndices.length > 0 ? Math.min(...brokenIndices) : null

  const containerStyle = tampered
    ? 'border-rose-200 bg-gradient-to-r from-rose-50/90 via-white to-amber-50/50'
    : isValid
      ? 'border-emerald-200/90 bg-gradient-to-r from-emerald-50/75 via-white to-slate-50/80'
      : 'border-slate-200 bg-white'

  return (
    <section
      className={`rounded-2xl border px-5 py-4 shadow-sm transition duration-200 ${containerStyle}`}
    >
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-start gap-3.5">
          <div className="relative mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-slate-200/80 bg-white shadow-2xs">
            {tampered ? (
              <>
                <span className="absolute inline-flex h-3.5 w-3.5 animate-ping rounded-full bg-rose-400 opacity-75" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-rose-600" />
              </>
            ) : isValid ? (
              <>
                <span className="absolute inline-flex h-3.5 w-3.5 animate-ping rounded-full bg-emerald-400 opacity-70" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500" />
              </>
            ) : (
              <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-slate-400" />
            )}
          </div>

          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Live Ledger Health
              </span>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase tabular-nums ${
                  tampered
                    ? 'border-rose-300 bg-rose-100 text-rose-800'
                    : isValid
                      ? 'border-emerald-300 bg-emerald-100/80 text-emerald-800'
                      : 'border-slate-200 bg-slate-100 text-slate-600'
                }`}
              >
                {tampered
                  ? 'Tampering Detected'
                  : isValid
                    ? 'Cryptographically Intact'
                    : isLoading
                      ? 'Syncing...'
                      : 'Standby'}
              </span>
            </div>

            <h2 className="mt-1 text-base font-bold tracking-tight text-slate-900 sm:text-lg">
              {tampered
                ? `Integrity Alert: ${brokenCount} Compromised & ${impactedCount} Downstream Block(s)`
                : chainLength === 0
                  ? 'Ledger Ready — Mint or Seed Genesis Block'
                  : 'All Blocks, Links & Dual Ed25519 Signatures Verified'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              {tampered
                ? 'Inspect broken connectors in the Visual Chain Strip below or reset to recover baseline.'
                : 'Real-time cryptographic attestation anchored by per-creator and ProvenanceOS server notary keys.'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="rounded-xl border border-slate-200/90 bg-white px-3 py-2 shadow-2xs">
            <div className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
              Chain Length
            </div>
            <div className="mt-0.5 font-mono text-sm font-bold text-slate-900 tabular-nums">
              {chainLength} {chainLength === 1 ? 'block' : 'blocks'}
            </div>
          </div>

          {notaryMeta && (
            <div className="rounded-xl border border-slate-200/90 bg-white px-3 py-2 shadow-2xs">
              <div className="flex items-center justify-between gap-2 text-[10px] font-medium uppercase tracking-wide text-slate-400">
                <span>Notary Fingerprint ({notaryMeta.algorithm})</span>
                <CopyButton
                  value={notaryFingerprint || notaryMeta.public_key_hex}
                  label="Copy"
                  title="Copy active notary key fingerprint"
                />
              </div>
              <div className="mt-0.5 font-mono text-xs font-semibold text-indigo-700 tabular-nums">
                FP:{(notaryFingerprint || notaryMeta.public_key_hex).slice(0, 16)}…
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            {tampered && firstBrokenIndex !== null && (
              <button
                type="button"
                onClick={() => onFocusBlock(firstBrokenIndex)}
                className="rounded-xl bg-rose-600 px-3.5 py-2 font-mono text-xs font-bold text-white shadow-sm transition duration-150 hover:bg-rose-700 active:scale-[0.98] tabular-nums"
              >
                🎯 Focus Broken #{firstBrokenIndex}
              </button>
            )}
            <button
              type="button"
              onClick={onVerifyChain}
              disabled={isVerifying}
              className="rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition duration-150 hover:bg-slate-800 active:scale-[0.98] disabled:opacity-50"
            >
              {isVerifying ? 'Auditing...' : '🛡️ Verify Chain'}
            </button>
            <button
              type="button"
              onClick={onOpenVerifyModal}
              className="rounded-xl border border-emerald-200 bg-white px-3 py-2 text-xs font-semibold text-emerald-700 shadow-2xs transition duration-150 hover:bg-emerald-50 active:scale-[0.98]"
            >
              🧾 Inspect Receipt
            </button>
            <button
              type="button"
              onClick={onOpenAuditModal}
              className="rounded-xl border border-violet-200 bg-white px-3 py-2 text-xs font-semibold text-violet-700 shadow-2xs transition duration-150 hover:bg-violet-50 active:scale-[0.98]"
            >
              📜 Audit Bundle
            </button>
          </div>
        </div>
      </div>
    </section>
  )
}
