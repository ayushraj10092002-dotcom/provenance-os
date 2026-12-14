import { useState, type DragEvent, type FormEvent } from 'react'
import type {
  ArtifactCreateRequest,
  AuthoringMode,
  BatchFileUploadPayload,
  BatchUploadResponse,
  FileUploadPayload,
  LedgerBlock,
  UserProfile,
} from '../types/provenance'
import { computeClientSha256, formatBytes } from '../utils/format'
import { AuthoringBadge } from './AuthoringBadge'

const AUTHORING_OPTIONS: Array<{ value: AuthoringMode; label: string; hint: string }> = [
  { value: 'human', label: 'Human', hint: 'Directly authored' },
  { value: 'ai_assisted', label: 'AI Assisted', hint: 'Human + model' },
  { value: 'unverified', label: 'Unverified', hint: 'Unattested origin' },
]

interface SelectedFileEntry {
  file: File
  sha256: string
}

interface ArtifactComposerProps {
  currentUser: UserProfile | null
  latestBlock: LedgerBlock | null
  parentHash: string
  onParentHashChange: (value: string) => void
  isSubmitting: boolean
  errorMessage: string | null
  lastMintedBlock: LedgerBlock | null
  lastBatchResult: BatchUploadResponse | null
  onOpenAuth: () => void
  onSubmitText: (payload: ArtifactCreateRequest) => Promise<boolean>
  onSubmitFile: (payload: FileUploadPayload) => Promise<boolean>
  onSubmitBatchFiles: (payload: BatchFileUploadPayload) => Promise<boolean>
}

export function ArtifactComposer({
  currentUser,
  latestBlock,
  parentHash,
  onParentHashChange,
  isSubmitting,
  errorMessage,
  lastMintedBlock,
  lastBatchResult,
  onOpenAuth,
  onSubmitText,
  onSubmitFile,
  onSubmitBatchFiles,
}: ArtifactComposerProps) {
  const [composerTab, setComposerTab] = useState<'file' | 'text'>('file')
  const [title, setTitle] = useState('')
  const [content, setContent] = useState('')
  const [notes, setNotes] = useState('')
  const [redactionNote, setRedactionNote] = useState('')
  const [redactedSectionsText, setRedactedSectionsText] = useState('')
  const [disclosedSegmentsText, setDisclosedSegmentsText] = useState('')
  const [showRedactionOptions, setShowRedactionOptions] = useState(false)
  const [authoringMode, setAuthoringMode] = useState<AuthoringMode>('human')

  const [selectedFiles, setSelectedFiles] = useState<SelectedFileEntry[]>([])
  const [isHashingFile, setIsHashingFile] = useState(false)
  const [isDragging, setIsDragging] = useState(false)
  const [copiedField, setCopiedField] = useState<string | null>(null)

  const isBatchMode = composerTab === 'file' && selectedFiles.length > 1
  const totalSelectedBytes = selectedFiles.reduce((sum, entry) => sum + entry.file.size, 0)

  async function handleFileSelection(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return
    const files = Array.from(fileList)
    setIsHashingFile(true)
    try {
      const hashed = await Promise.all(
        files.map(async (file) => ({
          file,
          sha256: await computeClientSha256(file),
        })),
      )
      setSelectedFiles(hashed)
      if (hashed.length === 1 && !title.trim()) {
        setTitle(hashed[0].file.name)
      }
    } finally {
      setIsHashingFile(false)
    }
  }

  function removeSelectedFile(indexToRemove: number) {
    setSelectedFiles((prev) => prev.filter((_, idx) => idx !== indexToRemove))
  }

  function handleDrop(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault()
    setIsDragging(false)
    if (event.dataTransfer.files && event.dataTransfer.files.length > 0) {
      void handleFileSelection(event.dataTransfer.files)
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!currentUser) {
      onOpenAuth()
      return
    }

    const trimmedParent = parentHash.trim() || null
    const trimmedNotes = notes.trim() || null

    let ok = false
    if (composerTab === 'file') {
      if (selectedFiles.length === 0) return
      if (selectedFiles.length > 1) {
        ok = await onSubmitBatchFiles({
          files: selectedFiles.map((item) => item.file),
          authoring_mode: authoringMode,
          title_prefix: title.trim() || null,
          notes: trimmedNotes,
        })
      } else {
        const single = selectedFiles[0].file
        ok = await onSubmitFile({
          file: single,
          title: title.trim() || single.name,
          authoring_mode: authoringMode,
          parent_hash: trimmedParent,
          notes: trimmedNotes,
        })
      }
      if (ok) {
        setSelectedFiles([])
      }
    } else {
      const disclosedSegments = disclosedSegmentsText
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean)
      const redactedSections = redactedSectionsText
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)

      ok = await onSubmitText({
        title: title.trim(),
        content: content.trim(),
        authoring_mode: authoringMode,
        parent_hash: trimmedParent,
        notes: trimmedNotes,
        disclosed_segments: disclosedSegments.length > 0 ? disclosedSegments : null,
        redacted_sections: redactedSections.length > 0 ? redactedSections : null,
        redaction_note: redactionNote.trim() || null,
      })
      if (ok) {
        setContent('')
        setRedactionNote('')
        setRedactedSectionsText('')
        setDisclosedSegmentsText('')
      }
    }

    if (ok) {
      setTitle('')
      setNotes('')
      onParentHashChange('')
    }
  }

  async function copyValue(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value)
      setCopiedField(label)
      setTimeout(() => setCopiedField(null), 1500)
    } catch {
      // Ignore clipboard permission errors in non-HTTPS environments.
    }
  }

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">✍️ Artifact Composer</h2>
          <p className="text-xs text-slate-500">
            Dual-sign single files, multi-file batches, or text payloads with zero raw file blobs.
          </p>
        </div>
        <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-500">
          {composerTab === 'file'
            ? isBatchMode
              ? 'POST /artifacts/batch-upload'
              : 'POST /artifacts/upload'
            : 'POST /artifacts'}
        </span>
      </div>

      {!currentUser ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center">
          <p className="text-sm font-semibold text-slate-900">🔐 Creator Authentication Required</p>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            Anyone can verify files, inspect certificates, and export audit bundles publicly. Sign
            in to mint cryptographically signed single or batch records.
          </p>
          <button
            type="button"
            onClick={onOpenAuth}
            className="mt-4 inline-flex items-center justify-center rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-700"
          >
            🔐 Sign In / Register Creator Identity
          </button>
        </div>
      ) : (
        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-200 bg-slate-100 p-1">
            <button
              type="button"
              onClick={() => setComposerTab('file')}
              className={`rounded-lg px-2.5 py-2 text-xs font-semibold transition ${
                composerTab === 'file'
                  ? 'bg-white text-emerald-700 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              📁 Upload File(s)
            </button>
            <button
              type="button"
              onClick={() => setComposerTab('text')}
              className={`rounded-lg px-2.5 py-2 text-xs font-semibold transition ${
                composerTab === 'text'
                  ? 'bg-white text-emerald-700 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              📝 Text / Prompt Payload
            </button>
          </div>

          <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-white px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700">
                🔐 Cryptographically Signed Identity
              </span>
              <span className="font-mono text-[11px] text-slate-500">
                FP: {currentUser.key_fingerprint.slice(0, 12)}…
              </span>
            </div>
            <div className="mt-2">
              <input
                type="text"
                value={currentUser.name}
                readOnly
                disabled
                aria-label="Locked creator identity"
                className="w-full cursor-not-allowed rounded-lg border border-emerald-200 bg-white px-3 py-1.5 text-sm font-medium text-emerald-900"
              />
            </div>
          </div>

          {composerTab === 'file' ? (
            <div className="space-y-2.5">
              <label
                onDragOver={(e) => {
                  e.preventDefault()
                  setIsDragging(true)
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-5 text-center transition ${
                  isDragging
                    ? 'border-emerald-500 bg-emerald-50'
                    : 'border-slate-300 bg-slate-50/70 hover:border-slate-400 hover:bg-slate-50'
                }`}
              >
                <input
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void handleFileSelection(e.target.files)}
                />
                <span className="text-xs font-semibold text-slate-700">
                  {selectedFiles.length > 0
                    ? `${selectedFiles.length} file${selectedFiles.length === 1 ? '' : 's'} selected (${formatBytes(totalSelectedBytes)})`
                    : 'Drop one or multiple files (PDF, image, code, audio/video, datasets)'}
                </span>
                <span className="mt-1 text-[11px] text-slate-500">
                  {isHashingFile
                    ? 'Computing client-side SHA-256 previews...'
                    : 'or click to browse — select multiple files to mint a sequential batch'}
                </span>
              </label>

              {selectedFiles.length > 0 && (
                <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
                  <div className="flex items-center justify-between text-slate-600">
                    <span>
                      Client SHA-256 Preview ({selectedFiles.length}{' '}
                      {selectedFiles.length === 1 ? 'file' : 'files'})
                    </span>
                    <span className="font-mono text-[10px] font-semibold text-emerald-700">
                      Total: {formatBytes(totalSelectedBytes)}
                    </span>
                  </div>

                  <ul className="max-h-44 space-y-2 overflow-y-auto pr-1">
                    {selectedFiles.map((entry, idx) => (
                      <li
                        key={`${entry.file.name}-${idx}`}
                        className="rounded-lg border border-slate-200 bg-white p-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-medium text-slate-800">
                            {entry.file.name}
                          </span>
                          <div className="flex shrink-0 items-center gap-2">
                            <span className="font-mono text-[10px] text-slate-500">
                              {formatBytes(entry.file.size)} •{' '}
                              {entry.file.type || 'application/octet-stream'}
                            </span>
                            <button
                              type="button"
                              onClick={() => removeSelectedFile(idx)}
                              aria-label={`Remove ${entry.file.name}`}
                              className="rounded px-1.5 py-0.5 text-[11px] text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                            >
                              ×
                            </button>
                          </div>
                        </div>
                        <div className="mt-1 break-all font-mono text-[10px] text-emerald-700">
                          {entry.sha256}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-slate-700">Artifact Content</span>
              <textarea
                value={content}
                onChange={(e) => setContent(e.target.value)}
                rows={4}
                placeholder="Paste text, code, or prompt payload to fingerprint..."
                required
                className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
              />
            </label>
          )}

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">
              {isBatchMode ? 'Title Prefix (optional)' : 'Title'}
            </span>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={
                isBatchMode
                  ? 'e.g. Q4 Dataset Release (applied to each file)'
                  : composerTab === 'file'
                    ? 'Defaults to file name if omitted'
                    : 'e.g. Original Draft'
              }
              required={composerTab === 'text'}
              className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
            />
          </label>

          <div className="space-y-1.5">
            <span className="text-xs font-medium text-slate-700">Authoring Mode</span>
            <div className="grid grid-cols-3 gap-2">
              {AUTHORING_OPTIONS.map((option) => {
                const active = authoringMode === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => setAuthoringMode(option.value)}
                    className={`rounded-xl border px-3 py-2 text-left transition ${
                      active
                        ? 'border-emerald-500 bg-emerald-50 text-emerald-900 shadow-xs'
                        : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 hover:text-slate-900'
                    }`}
                  >
                    <div className="text-xs font-semibold">{option.label}</div>
                    <div className="text-[11px] text-slate-500">{option.hint}</div>
                  </button>
                )
              })}
            </div>
          </div>

          {!isBatchMode && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="parent-hash-input" className="text-xs font-medium text-slate-700">
                  Parent Hash <span className="text-slate-400">(optional lineage link)</span>
                </label>
                {latestBlock && (
                  <button
                    type="button"
                    onClick={() => onParentHashChange(latestBlock.artifact_hash)}
                    className="text-[11px] font-medium text-indigo-600 hover:text-indigo-700"
                  >
                    Link latest #{latestBlock.index}
                  </button>
                )}
              </div>
              <input
                id="parent-hash-input"
                type="text"
                value={parentHash}
                onChange={(e) => onParentHashChange(e.target.value)}
                placeholder={
                  latestBlock
                    ? 'Optional parent artifact_hash to build revision lineage'
                    : 'Leave blank for genesis block'
                }
                className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-800 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
              />
            </div>
          )}

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700">
              Notes <span className="text-slate-400">(optional)</span>
            </span>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g. Camera RAW export or batch release archive"
              className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
            />
          </label>

          {composerTab === 'text' && (
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
              <button
                type="button"
                onClick={() => setShowRedactionOptions((prev) => !prev)}
                className="flex w-full items-center justify-between text-xs font-medium text-indigo-700 hover:text-indigo-800"
              >
                <span>🕵️ Selective Disclosure / Redaction Note (optional)</span>
                <span className="font-mono text-[11px] text-slate-500">
                  {showRedactionOptions ? 'Hide' : 'Configure'}
                </span>
              </button>

              {showRedactionOptions && (
                <div className="mt-3 space-y-3 border-t border-slate-200 pt-3">
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-600">Disclosure Note</span>
                    <input
                      type="text"
                      value={redactionNote}
                      onChange={(e) => setRedactionNote(e.target.value)}
                      placeholder="e.g. Executive summary public; client numbers redacted"
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-600">
                      Redacted Sections <span className="text-slate-400">(comma-separated)</span>
                    </span>
                    <input
                      type="text"
                      value={redactedSectionsText}
                      onChange={(e) => setRedactedSectionsText(e.target.value)}
                      placeholder="e.g. Appendix A, Calibration Table"
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-[11px] text-slate-600">
                      Disclosed Segments{' '}
                      <span className="text-slate-400">(one per line; blank = any line)</span>
                    </span>
                    <textarea
                      value={disclosedSegmentsText}
                      onChange={(e) => setDisclosedSegmentsText(e.target.value)}
                      rows={2}
                      placeholder="Paste exact public lines eligible for redacted verification..."
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-800 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none"
                    />
                  </label>
                </div>
              )}
            </div>
          )}

          {errorMessage && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              {errorMessage}
            </div>
          )}

          <button
            type="submit"
            disabled={
              isSubmitting ||
              (composerTab === 'file' && (selectedFiles.length === 0 || isHashingFile))
            }
            className="w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSubmitting
              ? 'Dual-Signing & Minting...'
              : composerTab === 'file'
                ? isBatchMode
                  ? `Mint Batch (${selectedFiles.length} Dual-Signed File Blocks)`
                  : 'Mint Dual-Signed File Block'
                : 'Mint Dual-Signed Text Block'}
          </button>
        </form>
      )}

      {lastBatchResult && (
        <div className="mt-5 rounded-xl border border-indigo-200 bg-indigo-50/70 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold uppercase tracking-wider text-indigo-800">
              ✅ Batch Minted: {lastBatchResult.batch_id}
            </span>
            <span className="font-mono text-[11px] text-slate-600">
              {lastBatchResult.count} blocks • {formatBytes(lastBatchResult.total_bytes)}
            </span>
          </div>
          <div className="mt-2 font-mono text-[11px] text-slate-600">
            Indices: {lastBatchResult.blocks.map((b) => `#${b.index}`).join(', ')}
          </div>
        </div>
      )}

      {lastMintedBlock && (
        <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50/60 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-emerald-800">
              ✅ Newly Minted Block #{lastMintedBlock.index} ({lastMintedBlock.artifact_type})
            </span>
            <AuthoringBadge mode={lastMintedBlock.authoring_mode} />
          </div>
          <dl className="mt-3 space-y-2 text-xs">
            <div>
              <dt className="flex items-center justify-between text-slate-600">
                <span>artifact_hash</span>
                <button
                  type="button"
                  onClick={() => void copyValue('artifact', lastMintedBlock.artifact_hash)}
                  className="text-[11px] font-medium text-slate-600 hover:text-slate-900"
                >
                  {copiedField === 'artifact' ? 'Copied' : 'Copy'}
                </button>
              </dt>
              <dd className="mt-0.5 break-all rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px] text-slate-800">
                {lastMintedBlock.artifact_hash}
              </dd>
            </div>
            <div>
              <dt className="flex items-center justify-between text-slate-600">
                <span>notary signature_or_digest</span>
                <button
                  type="button"
                  onClick={() => void copyValue('sig', lastMintedBlock.signature_or_digest)}
                  className="text-[11px] font-medium text-slate-600 hover:text-slate-900"
                >
                  {copiedField === 'sig' ? 'Copied' : 'Copy'}
                </button>
              </dt>
              <dd className="mt-0.5 break-all rounded border border-emerald-200 bg-white px-2 py-1 font-mono text-[11px] text-emerald-700">
                {lastMintedBlock.signature_or_digest}
              </dd>
            </div>
          </dl>
        </div>
      )}
    </section>
  )
}
