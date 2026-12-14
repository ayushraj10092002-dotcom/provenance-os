import { useState, type DragEvent } from 'react'
import { verifyUploadedFile } from '../api/client'
import type { FileVerificationResponse } from '../types/provenance'
import { computeClientSha256, formatBytes } from '../utils/format'
import { AuthoringBadge } from './AuthoringBadge'

interface FileVerifierPanelProps {
  scopedBlockIndex?: number | null
  onOpenCertificate?: (blockIndex: number) => void
}

export function FileVerifierPanel({
  scopedBlockIndex = null,
  onOpenCertificate,
}: FileVerifierPanelProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [localHash, setLocalHash] = useState<string>('')
  const [isVerifying, setIsVerifying] = useState(false)
  const [isDragging, setIsDragging] = useState(false)
  const [result, setResult] = useState<FileVerificationResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  async function runVerification(file: File) {
    setSelectedFile(file)
    setResult(null)
    setErrorMessage(null)
    setIsVerifying(true)
    try {
      const [digest, response] = await Promise.all([
        computeClientSha256(file),
        verifyUploadedFile(file, scopedBlockIndex),
      ])
      setLocalHash(digest)
      setResult(response)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'File verification failed.')
    } finally {
      setIsVerifying(false)
    }
  }

  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault()
    setIsDragging(false)
    const dropped = event.dataTransfer.files?.[0]
    if (dropped) {
      void runVerification(dropped)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            📄 Verify File Authenticity{' '}
            {scopedBlockIndex !== null ? `(Block #${scopedBlockIndex})` : ''}
          </h2>
          <p className="text-xs text-slate-500">
            Public zero-login check: drop any file to test whether its exact bytes match a
            dual-signed ledger record (even 1 modified byte fails).
          </p>
        </div>
        <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-500">
          POST /verify/file
        </span>
      </div>

      <label
        onDragOver={(e) => {
          e.preventDefault()
          setIsDragging(true)
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-5 text-center transition ${
          isDragging
            ? 'border-indigo-400 bg-indigo-50/70'
            : 'border-slate-300 bg-slate-50/70 hover:border-slate-400 hover:bg-slate-50'
        }`}
      >
        <input
          type="file"
          className="hidden"
          onChange={(e) => {
            const picked = e.target.files?.[0]
            if (picked) void runVerification(picked)
          }}
        />
        <span className="text-xs font-semibold text-slate-700">
          {isVerifying
            ? 'Streaming SHA-256 & Auditing Dual Signatures...'
            : selectedFile
              ? `${selectedFile.name} (${formatBytes(selectedFile.size)})`
              : 'Drop a file here or click to verify authenticity'}
        </span>
        {localHash && (
          <span className="mt-1 break-all font-mono text-[11px] text-slate-500">
            SHA-256: {localHash}
          </span>
        )}
      </label>

      {errorMessage && (
        <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
          {errorMessage}
        </div>
      )}

      {result && (
        <div
          className={`mt-4 rounded-xl border p-4 ${
            result.verified
              ? 'border-emerald-200 bg-emerald-50/70'
              : 'border-rose-200 bg-rose-50/75'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-bold tracking-wider ${
                result.verified
                  ? 'border-emerald-300 bg-white text-emerald-700'
                  : 'border-rose-300 bg-white text-rose-700'
              }`}
            >
              {result.verified ? '✅ ' : '🚨 '}
              {result.status}
            </span>

            {result.matched_block && onOpenCertificate && (
              <button
                type="button"
                onClick={() => onOpenCertificate(result.matched_block!.index)}
                className="rounded-lg border border-emerald-300 bg-white px-3 py-1 text-xs font-medium text-emerald-700 transition hover:bg-emerald-50"
              >
                🪪 Open Certificate #{result.matched_block.index}
              </button>
            )}
          </div>

          <p className="mt-2 text-xs text-slate-700">{result.message}</p>

          {result.matched_block && (
            <div className="mt-3 grid grid-cols-1 gap-2 rounded-lg border border-slate-200 bg-white p-3 text-xs sm:grid-cols-3">
              <div>
                <div className="text-[11px] text-slate-500">Creator Identity</div>
                <div className="mt-0.5 font-medium text-slate-900">{result.creator_name}</div>
                <div className="mt-1">
                  <AuthoringBadge mode={result.matched_block.authoring_mode} />
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Dual Signatures</div>
                <div className="mt-0.5 font-mono text-[11px] text-slate-700">
                  Creator: {result.creator_signature_valid ? 'VALID' : 'INVALID'}
                </div>
                <div className="font-mono text-[11px] text-slate-700">
                  Notary: {result.notary_signature_valid ? 'VALID' : 'INVALID'}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Lineage Ancestry</div>
                <div className="mt-0.5 font-mono text-[11px] text-indigo-700">
                  {result.lineage.map((b) => `#${b.index}`).join(' → ') ||
                    `#${result.matched_block.index}`}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
