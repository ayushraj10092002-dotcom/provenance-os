import { useEffect, useState } from 'react'
import type { ProvenanceProofReceipt } from '../types/provenance'

interface ProofReceiptModalProps {
  blockIndex: number | null
  receipt: ProvenanceProofReceipt | null
  isLoading: boolean
  errorMessage: string | null
  onClose: () => void
}

export function ProofReceiptModal({
  blockIndex,
  receipt,
  isLoading,
  errorMessage,
  onClose,
}: ProofReceiptModalProps) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (blockIndex === null) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [blockIndex, onClose])

  if (blockIndex === null) {
    return null
  }

  const formattedJson = receipt ? JSON.stringify(receipt, null, 2) : ''

  async function handleCopyJson() {
    if (!formattedJson) return
    try {
      await navigator.clipboard.writeText(formattedJson)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // Ignore clipboard failures in restricted contexts.
    }
  }

  function handleDownloadJson() {
    if (!formattedJson || blockIndex === null) return
    const blob = new Blob([formattedJson], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `provenance-block-${blockIndex}-receipt.json`
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="proof-modal-title"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-6 py-4">
          <div>
            <h3 id="proof-modal-title" className="text-base font-semibold text-slate-900">
              📜 Provenance Proof Receipt — Block #{blockIndex}
            </h3>
            <p className="font-mono text-xs text-slate-500">
              GET /proof/{blockIndex} (Public Dual-Signature Audit)
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100"
          >
            Close
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-6">
          {isLoading ? (
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-8 text-center text-sm text-slate-500">
              Generating dual-signature proof receipt...
            </div>
          ) : errorMessage ? (
            <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700">
              {errorMessage}
            </div>
          ) : receipt ? (
            <>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">Chain Status</div>
                  <div
                    className={`mt-1 font-mono text-xs font-semibold ${
                      receipt.chain_valid ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {receipt.chain_valid ? 'VALID' : 'TAMPERED'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">Creator Signature</div>
                  <div
                    className={`mt-1 font-mono text-xs font-semibold ${
                      receipt.creator_signature_valid ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {receipt.creator_signature_valid ? 'VALID' : 'INVALID'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">Notary Signature</div>
                  <div
                    className={`mt-1 font-mono text-xs font-semibold ${
                      receipt.notary_signature_valid ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {receipt.notary_signature_valid ? 'VALID' : 'INVALID'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">Previous Link</div>
                  <div
                    className={`mt-1 font-mono text-xs font-semibold ${
                      receipt.previous_link_valid ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {receipt.previous_link_valid ? 'INTACT' : 'BROKEN'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">Dual Signature</div>
                  <div
                    className={`mt-1 font-mono text-xs font-semibold ${
                      receipt.dual_signature_valid ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {receipt.dual_signature_valid ? 'VERIFIED' : 'FAILED'}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                  <div className="text-slate-500">Creator Ed25519 Public Key</div>
                  <div className="mt-1.5 break-all font-mono text-[11px] text-indigo-700">
                    {receipt.creator_public_key}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                  <div className="flex items-center justify-between text-slate-500">
                    <span>Notary Key ({receipt.signing_metadata.algorithm})</span>
                    <span className="font-mono text-[10px] text-slate-400">
                      {receipt.signing_metadata.key_source}
                    </span>
                  </div>
                  <div className="mt-1.5 break-all font-mono text-[11px] text-emerald-700">
                    {receipt.signing_metadata.public_key_hex}
                  </div>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-700">Receipt JSON Payload</div>
                <pre className="max-h-72 overflow-auto rounded-xl border border-slate-200 bg-slate-50 p-4 font-mono text-[11px] leading-relaxed text-slate-800">
                  {formattedJson}
                </pre>
              </div>
            </>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 bg-slate-50/70 px-6 py-4">
          <button
            type="button"
            onClick={() => void handleCopyJson()}
            disabled={!receipt || isLoading}
            className="rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {copied ? 'Copied JSON' : 'Copy Proof JSON'}
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            disabled={!receipt || isLoading}
            className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Download provenance-block-{blockIndex}-receipt.json
          </button>
        </div>
      </div>
    </div>
  )
}
