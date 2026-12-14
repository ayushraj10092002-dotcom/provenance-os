import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react'
import { verifyAuditBundle, verifyProofReceipt } from '../api/client'
import type { BundleVerifyResponse, ReceiptVerifyResponse } from '../types/provenance'

interface VerifyReceiptModalProps {
  isOpen: boolean
  onClose: () => void
}

type VerifierMode = 'receipt' | 'bundle'

function detectPayloadMode(raw: string): VerifierMode | null {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    if (
      parsed &&
      typeof parsed === 'object' &&
      ('bundle_sha256' in parsed || 'notary_bundle_signature' in parsed)
    ) {
      return 'bundle'
    }
    if (
      parsed &&
      typeof parsed === 'object' &&
      ('expected_block_hash' in parsed || 'block' in parsed)
    ) {
      return 'receipt'
    }
  } catch {
    // Wait until valid JSON is provided.
  }
  return null
}

export function VerifyReceiptModal({ isOpen, onClose }: VerifyReceiptModalProps) {
  const [mode, setMode] = useState<VerifierMode>('receipt')
  const [rawJson, setRawJson] = useState('')
  const [fileName, setFileName] = useState<string | null>(null)
  const [isVerifying, setIsVerifying] = useState(false)
  const [receiptResult, setReceiptResult] = useState<ReceiptVerifyResponse | null>(null)
  const [bundleResult, setBundleResult] = useState<BundleVerifyResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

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

  if (!isOpen) {
    return null
  }

  function handleModeChange(nextMode: VerifierMode) {
    setMode(nextMode)
    setReceiptResult(null)
    setBundleResult(null)
    setErrorMessage(null)
  }

  function handleRawJsonChange(value: string) {
    setRawJson(value)
    const detected = detectPayloadMode(value)
    if (detected && detected !== mode) {
      setMode(detected)
      setReceiptResult(null)
      setBundleResult(null)
    }
  }

  async function handleFileSelect(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    setFileName(file.name)
    setErrorMessage(null)
    setReceiptResult(null)
    setBundleResult(null)
    try {
      const content = await file.text()
      setRawJson(content)
      const detected = detectPayloadMode(content)
      if (detected) {
        setMode(detected)
      }
    } catch {
      setErrorMessage('Unable to read selected JSON file.')
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setErrorMessage(null)
    setReceiptResult(null)
    setBundleResult(null)

    let parsed: unknown
    try {
      parsed = JSON.parse(rawJson)
    } catch {
      setErrorMessage('Invalid JSON syntax. Please paste a valid proof receipt or audit bundle JSON.')
      return
    }

    const activeMode = detectPayloadMode(rawJson) ?? mode
    if (activeMode !== mode) {
      setMode(activeMode)
    }

    setIsVerifying(true)
    try {
      if (activeMode === 'bundle') {
        const res = await verifyAuditBundle(parsed)
        setBundleResult(res)
      } else {
        const res = await verifyProofReceipt(parsed)
        setReceiptResult(res)
      }
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : `${activeMode === 'bundle' ? 'Audit bundle' : 'Receipt'} verification failed.`,
      )
    } finally {
      setIsVerifying(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-md transition"
      role="dialog"
      aria-modal="true"
      aria-labelledby="verify-receipt-title"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-6 py-4">
          <div>
            <h3 id="verify-receipt-title" className="text-base font-semibold text-slate-900">
              🧾 Verify Receipt &amp; Audit Bundle JSON
            </h3>
            <p className="font-mono text-xs text-slate-500">
              {mode === 'bundle'
                ? 'POST /verify/bundle (SHA-256 Digest & Notary Ed25519 Seal Check)'
                : 'POST /verify/receipt (Public Ed25519 & Live Ledger Check)'}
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

        <form onSubmit={(e) => void handleSubmit(e)} className="flex-1 space-y-4 overflow-y-auto p-6">
          <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-200 bg-slate-100 p-1">
            <button
              type="button"
              onClick={() => handleModeChange('receipt')}
              className={`rounded-lg px-3 py-2 text-xs font-semibold transition ${
                mode === 'receipt'
                  ? 'bg-white text-emerald-700 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              🧾 Single Proof Receipt
            </button>
            <button
              type="button"
              onClick={() => handleModeChange('bundle')}
              className={`rounded-lg px-3 py-2 text-xs font-semibold transition ${
                mode === 'bundle'
                  ? 'bg-white text-violet-700 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              📦 Exported Audit Bundle
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100">
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleFileSelect(e)}
                className="hidden"
              />
              <span>{fileName ? `📄 Loaded: ${fileName}` : '📁 Upload Receipt or Bundle .json'}</span>
            </label>
            <span className="text-[11px] text-slate-500">
              Supports{' '}
              <code className="rounded bg-slate-100 px-1 font-mono text-slate-700">
                provenance-block-*-receipt.json
              </code>{' '}
              &amp;{' '}
              <code className="rounded bg-slate-100 px-1 font-mono text-slate-700">
                provenanceos-audit-bundle-*.json
              </code>
            </span>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">
              {mode === 'bundle' ? 'Signed Audit Bundle JSON Payload' : 'Receipt JSON Payload'}
            </span>
            <textarea
              value={rawJson}
              onChange={(e) => handleRawJsonChange(e.target.value)}
              rows={8}
              placeholder={
                mode === 'bundle'
                  ? '{"bundle_sha256": "...", "notary_bundle_signature": "...", "notary_signing_metadata": {...}, "blocks": [...], "forensics": {...}}'
                  : '{"block_index": 0, "expected_block_hash": "...", "block": {...}}'
              }
              required
              className="w-full rounded-xl border border-slate-300 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 placeholder:text-slate-400 focus:border-emerald-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
            />
          </label>

          {errorMessage && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              {errorMessage}
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={isVerifying || !rawJson.trim()}
              className={`rounded-xl px-4 py-2 text-xs font-semibold text-white shadow-sm transition disabled:cursor-not-allowed disabled:opacity-40 ${
                mode === 'bundle'
                  ? 'bg-violet-600 hover:bg-violet-700'
                  : 'bg-emerald-600 hover:bg-emerald-700'
              }`}
            >
              {isVerifying
                ? mode === 'bundle'
                  ? 'Verifying Audit Bundle...'
                  : 'Verifying Receipt...'
                : mode === 'bundle'
                  ? '🔍 Verify Audit Bundle'
                  : '🔍 Verify Proof Receipt'}
            </button>
          </div>

          {receiptResult && (
            <div
              className={`space-y-3 rounded-xl border p-4 ${
                receiptResult.verified
                  ? 'border-emerald-200 bg-emerald-50/70'
                  : 'border-rose-200 bg-rose-50/70'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span
                  className={`rounded-full border px-3 py-0.5 font-mono text-xs font-bold ${
                    receiptResult.verified
                      ? 'border-emerald-300 bg-white text-emerald-700'
                      : 'border-rose-300 bg-white text-rose-700'
                  }`}
                >
                  {receiptResult.verified ? '✅ ' : '🚨 '}
                  {receiptResult.status}
                </span>
                <span className="font-mono text-xs text-slate-600">
                  Block #{receiptResult.block_index}
                </span>
              </div>

              <p className="text-xs text-slate-700">{receiptResult.message}</p>

              <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
                {[
                  { label: 'Block Hash', ok: receiptResult.expected_block_hash_valid },
                  { label: 'Creator Sig', ok: receiptResult.creator_signature_valid },
                  { label: 'Notary Sig', ok: receiptResult.notary_signature_valid },
                  { label: 'Live Ledger', ok: receiptResult.matches_live_ledger },
                  { label: 'Chain Valid', ok: receiptResult.chain_valid },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="rounded-lg border border-slate-200 bg-white p-2 text-center"
                  >
                    <div className="text-[10px] text-slate-500">{item.label}</div>
                    <div
                      className={`mt-0.5 font-mono text-[11px] font-bold ${
                        item.ok ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {item.ok ? 'PASS' : 'FAIL'}
                    </div>
                  </div>
                ))}
              </div>

              {receiptResult.mismatches.length > 0 && (
                <ul className="space-y-1 rounded-lg border border-rose-200 bg-white p-3 text-xs text-rose-700">
                  {receiptResult.mismatches.map((msg, idx) => (
                    <li key={idx}>• {msg}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {bundleResult && (
            <div
              className={`space-y-3 rounded-xl border p-4 ${
                bundleResult.verified
                  ? 'border-emerald-200 bg-emerald-50/70'
                  : 'border-rose-200 bg-rose-50/70'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span
                  className={`rounded-full border px-3 py-0.5 font-mono text-xs font-bold ${
                    bundleResult.verified
                      ? 'border-emerald-300 bg-white text-emerald-700'
                      : 'border-rose-300 bg-white text-rose-700'
                  }`}
                >
                  {bundleResult.verified ? '✅ ' : '🚨 '}
                  {bundleResult.status}
                </span>
                <span className="font-mono text-xs text-slate-600">
                  v{bundleResult.bundle_version} • {bundleResult.chain_length} block(s)
                </span>
              </div>

              <p className="text-xs text-slate-700">{bundleResult.message}</p>

              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {[
                  { label: 'Bundle SHA-256', ok: bundleResult.bundle_sha256_valid },
                  { label: 'Notary Seal Sig', ok: bundleResult.notary_signature_valid },
                  { label: 'Server Notary Key', ok: bundleResult.notary_key_matches_server },
                  { label: 'Block Count', ok: bundleResult.block_count_matches },
                  { label: 'Embedded Block Sigs', ok: bundleResult.blocks_signature_valid },
                  { label: 'Snapshot Chain Clean', ok: bundleResult.bundle_chain_clean },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="rounded-lg border border-slate-200 bg-white p-2 text-center"
                  >
                    <div className="text-[10px] text-slate-500">{item.label}</div>
                    <div
                      className={`mt-0.5 font-mono text-[11px] font-bold ${
                        item.ok ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {item.ok ? 'PASS' : 'FAIL'}
                    </div>
                  </div>
                ))}
              </div>

              <div className="space-y-1 rounded-lg border border-slate-200 bg-white p-3 font-mono text-[10px]">
                <div className="text-slate-500">
                  Computed SHA-256:{' '}
                  <span className="break-all text-slate-800">
                    {bundleResult.computed_bundle_sha256}
                  </span>
                </div>
                <div className="text-slate-500">
                  Claimed SHA-256:{' '}
                  <span className="break-all text-slate-800">
                    {bundleResult.claimed_bundle_sha256}
                  </span>
                </div>
              </div>

              {bundleResult.mismatches.length > 0 && (
                <ul className="space-y-1 rounded-lg border border-rose-200 bg-white p-3 text-xs text-rose-700">
                  {bundleResult.mismatches.map((msg, idx) => (
                    <li key={idx}>• {msg}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      </div>
    </div>
  )
}
