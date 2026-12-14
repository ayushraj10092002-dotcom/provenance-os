import { useCallback, useEffect, useState } from 'react'
import { fetchProof } from '../api/client'
import type { ProvenanceProofReceipt, UserProfile } from '../types/provenance'
import { formatBytes } from '../utils/format'
import { AuthoringBadge } from './AuthoringBadge'
import { BlockAttestations } from './BlockAttestations'
import { FileVerifierPanel } from './FileVerifierPanel'
import { LineageGraph } from './LineageGraph'
import { SelectiveDisclosureChecker } from './SelectiveDisclosureChecker'

interface CertificatePageProps {
  blockIndex: number
  currentUser?: UserProfile | null
  onBackToConsole: () => void
  onNavigateCertificate: (index: number) => void
}

export function CertificatePage({
  blockIndex,
  currentUser = null,
  onBackToConsole,
  onNavigateCertificate,
}: CertificatePageProps) {
  const [receipt, setReceipt] = useState<ProvenanceProofReceipt | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [copiedShare, setCopiedShare] = useState(false)

  const reloadReceipt = useCallback(async () => {
    try {
      const data = await fetchProof(blockIndex)
      setReceipt(data)
      setErrorMessage(null)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to load certificate.')
    }
  }, [blockIndex])

  useEffect(() => {
    let cancelled = false
    async function loadReceipt() {
      try {
        const data = await fetchProof(blockIndex)
        if (!cancelled) {
          setReceipt(data)
          setErrorMessage(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMessage(err instanceof Error ? err.message : 'Unable to load certificate.')
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false)
        }
      }
    }
    void loadReceipt()
    return () => {
      cancelled = true
    }
  }, [blockIndex])

  const shareUrl =
    typeof window !== 'undefined' ? `${window.location.origin}/p/${blockIndex}` : `/p/${blockIndex}`

  async function handleCopyShareLink() {
    try {
      await navigator.clipboard.writeText(shareUrl)
      setCopiedShare(true)
      setTimeout(() => setCopiedShare(false), 1500)
    } catch {
      // Ignore clipboard failures.
    }
  }

  function handleDownloadReceipt() {
    if (!receipt) return
    const formatted = JSON.stringify(receipt, null, 2)
    const blob = new Blob([formatted], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `provenance-block-${blockIndex}-receipt.json`
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
  }

  const authentic = Boolean(
    receipt &&
      receipt.chain_valid &&
      receipt.dual_signature_valid &&
      receipt.previous_link_valid &&
      !receipt.tampering_detected,
  )

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white/90 backdrop-blur">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onBackToConsole}
              className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100"
            >
              ← Back to Console
            </button>
            <div>
              <h1 className="text-base font-bold text-slate-900">
                🪪 ProvenanceOS Public Certificate
              </h1>
              <p className="font-mono text-[11px] text-slate-500">/p/{blockIndex}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyShareLink()}
              className="rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-medium text-indigo-700 transition hover:bg-indigo-100"
            >
              {copiedShare ? 'Copied Share Link' : '🔗 Copy Share Link'}
            </button>
            <button
              type="button"
              onClick={handleDownloadReceipt}
              disabled={!receipt}
              className="rounded-xl bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-40"
            >
              📜 Download Receipt JSON
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-8 sm:px-6">
        {isLoading ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-12 text-center text-sm text-slate-500 shadow-sm">
            Verifying cryptographic certificate for Block #{blockIndex}...
          </div>
        ) : errorMessage || !receipt ? (
          <div className="rounded-2xl border border-rose-200 bg-rose-50 p-8 text-center shadow-sm">
            <h2 className="text-lg font-semibold text-rose-800">Certificate Unavailable</h2>
            <p className="mt-2 text-sm text-rose-700">
              {errorMessage || `Block #${blockIndex} could not be found.`}
            </p>
          </div>
        ) : (
          <>
            <section
              className={`rounded-2xl border p-6 shadow-md ${
                authentic
                  ? 'border-emerald-200 bg-gradient-to-br from-emerald-50/70 via-white to-slate-50'
                  : 'border-rose-300 bg-gradient-to-br from-rose-50/80 via-white to-slate-50'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <span
                    className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-bold tracking-wider ${
                      authentic
                        ? 'border-emerald-300 bg-white text-emerald-700'
                        : 'border-rose-300 bg-white text-rose-700'
                    }`}
                  >
                    {authentic
                      ? '✅ CRYPTOGRAPHICALLY AUTHENTIC CERTIFICATE'
                      : '🚨 VERIFICATION FAILED / TAMPERING DETECTED'}
                  </span>
                  <h2 className="mt-3 text-2xl font-bold text-slate-900">
                    {receipt.block.title || receipt.block.file_name || `Artifact Block #${blockIndex}`}
                  </h2>
                  <p className="mt-1 text-sm text-slate-600">
                    Attested by <strong className="text-slate-900">{receipt.block.creator_name}</strong>{' '}
                    on {new Date(receipt.block.timestamp).toLocaleString()}
                  </p>
                </div>

                <div className="flex flex-col items-end gap-2">
                  <AuthoringBadge mode={receipt.block.authoring_mode} />
                  <span className="rounded-md border border-slate-200 bg-white px-2.5 py-1 font-mono text-xs text-slate-700">
                    Block #{receipt.block.index} • {receipt.block.artifact_type.toUpperCase()}
                  </span>
                </div>
              </div>

              <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: 'Creator Ed25519', ok: receipt.creator_signature_valid },
                  { label: 'Server Notary Ed25519', ok: receipt.notary_signature_valid },
                  { label: 'Chain Hash Link', ok: receipt.previous_link_valid },
                  { label: 'Full Ledger Audit', ok: receipt.chain_valid },
                ].map((check) => (
                  <div
                    key={check.label}
                    className="rounded-xl border border-slate-200 bg-white p-3 shadow-2xs"
                  >
                    <div className="text-[11px] text-slate-500">{check.label}</div>
                    <div
                      className={`mt-1 font-mono text-xs font-bold ${
                        check.ok ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {check.ok ? '✓ VERIFIED' : '✕ FAILED'}
                    </div>
                  </div>
                ))}
              </div>

              {receipt.block.artifact_type === 'file' && (
                <div className="mt-5 grid grid-cols-1 gap-3 rounded-xl border border-violet-200 bg-violet-50/70 p-4 text-xs sm:grid-cols-3">
                  <div>
                    <div className="text-slate-500">File Name</div>
                    <div className="mt-0.5 font-mono font-semibold text-violet-900">
                      {receipt.block.file_name}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Exact Size</div>
                    <div className="mt-0.5 font-mono text-slate-800">
                      {formatBytes(receipt.block.file_size)} ({receipt.block.file_size} bytes)
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">MIME Type</div>
                    <div className="mt-0.5 font-mono text-slate-800">
                      {receipt.block.mime_type || 'application/octet-stream'}
                    </div>
                  </div>
                </div>
              )}

              {receipt.block.notes && (
                <div className="mt-4 rounded-xl border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700">
                  <span className="font-semibold text-slate-500">Provenance Notes: </span>
                  {receipt.block.notes}
                </div>
              )}

              <dl className="mt-5 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div className="rounded-xl border border-slate-200 bg-white p-3.5">
                  <dt className="text-slate-500">Artifact SHA-256 Digest</dt>
                  <dd className="mt-1 break-all font-mono text-[11px] text-slate-800">
                    {receipt.block.artifact_hash}
                  </dd>
                </div>
                <div className="rounded-xl border border-slate-200 bg-white p-3.5">
                  <dt className="text-slate-500">Creator Ed25519 Public Key</dt>
                  <dd className="mt-1 break-all font-mono text-[11px] text-indigo-700">
                    {receipt.creator_public_key}
                  </dd>
                </div>
                <div className="rounded-xl border border-slate-200 bg-white p-3.5">
                  <dt className="text-slate-500">Creator Signature</dt>
                  <dd className="mt-1 break-all font-mono text-[11px] text-indigo-700">
                    {receipt.block.creator_signature}
                  </dd>
                </div>
                <div className="rounded-xl border border-slate-200 bg-white p-3.5">
                  <dt className="text-slate-500">Notary Signature (Server Key)</dt>
                  <dd className="mt-1 break-all font-mono text-[11px] text-emerald-700">
                    {receipt.block.signature_or_digest}
                  </dd>
                </div>
              </dl>

              <BlockAttestations
                blockIndex={receipt.block.index}
                attestations={receipt.block.attestations ?? []}
                currentUser={currentUser}
                onAttested={reloadReceipt}
              />
            </section>

            <LineageGraph
              blocks={receipt.lineage}
              forensics={receipt.forensics}
              focusedIndex={receipt.block.index}
              title="🧬 Lineage Ancestry Graph"
              subtitle="Click any ancestor or revision node to open its public certificate."
              onNodeClick={onNavigateCertificate}
            />

            {receipt.block.artifact_type === 'text' && (
              <SelectiveDisclosureChecker
                blocks={[receipt.block]}
                scopedBlockIndex={blockIndex}
              />
            )}

            <FileVerifierPanel
              scopedBlockIndex={blockIndex}
              onOpenCertificate={onNavigateCertificate}
            />
          </>
        )}
      </main>
    </div>
  )
}
