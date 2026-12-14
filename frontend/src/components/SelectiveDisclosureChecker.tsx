import { useState, type FormEvent } from 'react'
import { verifyRedactedText } from '../api/client'
import type { LedgerBlock, RedactedVerifyResponse } from '../types/provenance'

interface SelectiveDisclosureCheckerProps {
  blocks: LedgerBlock[]
  scopedBlockIndex?: number | null
}

export function SelectiveDisclosureChecker({
  blocks,
  scopedBlockIndex = null,
}: SelectiveDisclosureCheckerProps) {
  const textBlocks = blocks.filter((b) => b.artifact_type === 'text')
  const [selectedBlockIndex, setSelectedBlockIndex] = useState<number>(
    scopedBlockIndex ?? textBlocks[0]?.index ?? 0,
  )
  const [textInput, setTextInput] = useState('')
  const [disclosedOnly, setDisclosedOnly] = useState(true)
  const [isChecking, setIsChecking] = useState(false)
  const [result, setResult] = useState<RedactedVerifyResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const effectiveIndex =
    scopedBlockIndex !== null
      ? scopedBlockIndex
      : textBlocks.some((b) => b.index === selectedBlockIndex)
        ? selectedBlockIndex
        : (textBlocks[0]?.index ?? 0)

  const targetBlock = blocks.find((b) => b.index === effectiveIndex) ?? null

  async function handleVerify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!textInput.trim()) return
    setIsChecking(true)
    setResult(null)
    setErrorMessage(null)
    try {
      const resp = await verifyRedactedText({
        original_or_disclosed_text: textInput,
        block_index: effectiveIndex,
        disclosed_only: disclosedOnly,
      })
      setResult(resp)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Selective disclosure check failed.')
    } finally {
      setIsChecking(false)
    }
  }

  function loadSampleSnippet() {
    if (!targetBlock) return
    if (targetBlock.disclosed_segments && targetBlock.disclosed_segments.length > 0) {
      setDisclosedOnly(true)
      setTextInput(targetBlock.disclosed_segments.join('\n'))
      return
    }
    if (targetBlock.content) {
      const firstLine = targetBlock.content
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find(Boolean)
      if (firstLine) {
        setDisclosedOnly(true)
        setTextInput(firstLine)
      }
    }
  }

  const statusBadge =
    result?.status === 'FULL_MATCH'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
      : result?.status === 'PARTIAL_DISCLOSURE_VERIFIED'
        ? 'border-indigo-200 bg-indigo-50 text-indigo-800'
        : 'border-rose-200 bg-rose-50 text-rose-800'

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-indigo-700">
            🕵️ Selective Disclosure / Redacted Proof Checker
          </h3>
          <p className="text-[11px] text-slate-500">
            Verify a full payload or a selectively disclosed snippet against stored segment digests.
          </p>
        </div>
        <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[10px] text-slate-500">
          POST /verify/redacted
        </span>
      </div>

      {textBlocks.length === 0 ? (
        <p className="text-xs text-slate-500">
          No text blocks available yet. Mint or seed text artifacts to test selective disclosure.
        </p>
      ) : (
        <form onSubmit={(e) => void handleVerify(e)} className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            {scopedBlockIndex === null ? (
              <label className="flex items-center gap-2 text-xs text-slate-700">
                <span>Block:</span>
                <select
                  value={effectiveIndex}
                  onChange={(e) => setSelectedBlockIndex(Number(e.target.value))}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-800 focus:border-indigo-500 focus:outline-none"
                >
                  {textBlocks.map((b) => (
                    <option key={b.index} value={b.index}>
                      #{b.index} — {b.title || 'Untitled'}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <span className="font-mono text-xs text-slate-700">
                Target: Block #{effectiveIndex}
              </span>
            )}

            <div className="flex items-center gap-3">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={disclosedOnly}
                  onChange={(e) => setDisclosedOnly(e.target.checked)}
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span>Disclosed snippet only</span>
              </label>
              {targetBlock && (targetBlock.disclosed_segments?.length || targetBlock.content) && (
                <button
                  type="button"
                  onClick={loadSampleSnippet}
                  className="text-[11px] font-medium text-indigo-600 hover:text-indigo-700"
                >
                  Load Disclosed Snippet
                </button>
              )}
            </div>
          </div>

          {targetBlock?.redaction_note && (
            <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-2 text-[11px] text-indigo-900">
              <strong className="font-semibold">Disclosure Note:</strong> {targetBlock.redaction_note}
              {targetBlock.redacted_sections && targetBlock.redacted_sections.length > 0 && (
                <span className="mt-1 block font-mono text-[10px] text-slate-600">
                  Redacted sections: {targetBlock.redacted_sections.join(' • ')}
                </span>
              )}
            </div>
          )}

          <textarea
            value={textInput}
            onChange={(e) => setTextInput(e.target.value)}
            rows={3}
            placeholder="Paste full text or a selectively disclosed excerpt to verify..."
            required
            className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-800 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/15"
          />

          <button
            type="submit"
            disabled={isChecking}
            className="rounded-xl border border-indigo-300 bg-indigo-50 px-4 py-2 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100 disabled:opacity-50"
          >
            {isChecking ? 'Verifying Disclosure...' : '🔍 Verify Disclosure'}
          </button>

          {errorMessage && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              {errorMessage}
            </div>
          )}

          {result && (
            <div className={`rounded-xl border p-3 ${statusBadge}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold">
                  {result.verified ? '✅ ' : '🚨 '}
                  {result.status}
                </span>
                <span className="font-mono text-[11px]">
                  Segments: {result.matched_segments_count}/{result.submitted_segments_count}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-700">{result.message}</p>
            </div>
          )}
        </form>
      )}
    </div>
  )
}
