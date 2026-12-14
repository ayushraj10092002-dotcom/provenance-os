import { useState } from 'react'
import type {
  AuthoringMode,
  ForensicFinding,
  LedgerBlock,
  UserProfile,
  VerificationResponse,
} from '../types/provenance'
import { computeRevisionDiff } from '../utils/diff'
import { formatBytes } from '../utils/format'
import { AuthoringBadge } from './AuthoringBadge'
import { BlockAttestations } from './BlockAttestations'
import { CopyButton } from './CopyButton'
import { LineageGraph } from './LineageGraph'
import { SelectiveDisclosureChecker } from './SelectiveDisclosureChecker'

interface ChainInspectorProps {
  blocks: LedgerBlock[]
  currentUser: UserProfile | null
  isLoading: boolean
  verification: VerificationResponse | null
  selectedBlockIndex?: number | null
  onSelectParentHash: (hash: string) => void
  onViewProof: (blockIndex: number) => void
  onOpenCertificate: (blockIndex: number) => void
  onAttested: () => Promise<void>
  onOpenAuth: () => void
}

function formatTimestamp(isoString: string): string {
  const parsed = new Date(isoString)
  if (Number.isNaN(parsed.getTime())) {
    return isoString
  }
  return parsed.toLocaleString()
}

function findParentBlock(blocks: LedgerBlock[], block: LedgerBlock): LedgerBlock | null {
  if (!block.parent_hash) return null
  return (
    blocks.find(
      (candidate) =>
        candidate.index < block.index &&
        (candidate.artifact_hash === block.parent_hash ||
          candidate.signature_or_digest === block.parent_hash ||
          candidate.creator_signature === block.parent_hash),
    ) ?? null
  )
}

function describeParentLinkTarget(parent: LedgerBlock, parentHash: string): string {
  if (parent.artifact_hash === parentHash) return 'artifact_hash'
  if (parent.signature_or_digest === parentHash) return 'signature_or_digest'
  if (parent.creator_signature === parentHash) return 'creator_signature'
  return 'hash'
}

function describeArtifactMetadata(block: LedgerBlock): string {
  if (block.artifact_type === 'file') {
    return `FILE: ${block.file_name || 'file'} (${formatBytes(block.file_size)}${
      block.mime_type ? `, ${block.mime_type}` : ''
    })`
  }
  return `TEXT: ${(block.content?.length ?? 0).toLocaleString()} chars`
}

function resolveNotesSummary(block: LedgerBlock): string {
  const parts: string[] = []
  if (block.notes?.trim()) parts.push(block.notes.trim())
  if (block.redaction_note?.trim()) parts.push(`Redaction: ${block.redaction_note.trim()}`)
  if ((block.redacted_sections?.length ?? 0) > 0) {
    parts.push(`${block.redacted_sections?.length} redacted section(s)`)
  }
  return parts.length > 0 ? parts.join(' • ') : 'None'
}

function resolveTextDiffParent(
  blocks: LedgerBlock[],
  block: LedgerBlock,
  position: number,
): LedgerBlock | null {
  if (block.artifact_type !== 'text' || !block.content) return null
  const explicitParent = findParentBlock(blocks, block)
  if (explicitParent && explicitParent.artifact_type === 'text' && explicitParent.content) {
    return explicitParent
  }
  if (position > 0) {
    const prev = blocks[position - 1]
    if (prev.artifact_type === 'text' && prev.content) {
      return prev
    }
  }
  return null
}

export function ChainInspector({
  blocks,
  currentUser,
  isLoading,
  verification,
  selectedBlockIndex = null,
  onSelectParentHash,
  onViewProof,
  onOpenCertificate,
  onAttested,
  onOpenAuth,
}: ChainInspectorProps) {
  const [expandedDiffs, setExpandedDiffs] = useState<Record<number, boolean>>({})
  const [focusedBlockIndex, setFocusedBlockIndex] = useState<number | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [modeFilter, setModeFilter] = useState<'all' | AuthoringMode>('all')
  const activeFocusedIndex = focusedBlockIndex ?? selectedBlockIndex

  function handleFocusNode(index: number) {
    setSearchQuery('')
    setModeFilter('all')
    setFocusedBlockIndex(index)
    window.requestAnimationFrame(() => {
      const el = document.getElementById(`ledger-block-${index}`)
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'center' })
      }
    })
  }

  function toggleDiff(blockIndex: number) {
    setExpandedDiffs((prev) => ({ ...prev, [blockIndex]: !prev[blockIndex] }))
  }

  const forensics = verification?.forensics
  const brokenIndices = forensics?.broken_indices ?? []
  const downstreamIndices = forensics?.downstream_impacted_indices ?? []
  const brokenSet = new Set(brokenIndices)
  const downstreamSet = new Set(downstreamIndices)
  const firstBrokenIndex = brokenIndices.length > 0 ? Math.min(...brokenIndices) : null
  const findingsByBlock = new Map<number, ForensicFinding[]>()
  for (const finding of forensics?.findings ?? []) {
    const existing = findingsByBlock.get(finding.block_index) ?? []
    existing.push(finding)
    findingsByBlock.set(finding.block_index, existing)
  }

  const totalBlocks = blocks.length
  const humanCount = blocks.filter((b) => b.authoring_mode === 'human').length
  const aiCount = blocks.filter((b) => b.authoring_mode === 'ai_assisted').length
  const unverifiedCount = blocks.filter((b) => b.authoring_mode === 'unverified').length
  const pct = (count: number) => (totalBlocks > 0 ? Math.round((count / totalBlocks) * 100) : 0)

  const normalizedQuery = searchQuery.trim().toLowerCase()
  const filteredBlocks = blocks
    .map((block, position) => ({ block, position }))
    .filter(({ block }) => {
      if (modeFilter !== 'all' && block.authoring_mode !== modeFilter) {
        return false
      }
      if (!normalizedQuery) {
        return true
      }
      const haystack = [
        String(block.index),
        `#${block.index}`,
        block.title ?? '',
        block.creator_name,
        block.file_name ?? '',
        block.artifact_hash,
        block.signature_or_digest,
      ]
        .join(' ')
        .toLowerCase()
      return haystack.includes(normalizedQuery)
    })

  const filterPills: Array<{ value: 'all' | AuthoringMode; label: string; count: number }> = [
    { value: 'all', label: 'All', count: totalBlocks },
    { value: 'human', label: 'Human', count: humanCount },
    { value: 'ai_assisted', label: 'AI Assisted', count: aiCount },
    { value: 'unverified', label: 'Unverified', count: unverifiedCount },
  ]

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">⛓️ Chain &amp; Lineage Inspector</h2>
          <p className="text-xs text-slate-500">
            Forensics X-Ray, parent-child derivation graph, and Human-vs-AI revision diffs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
          <span className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs text-slate-700">
            {blocks.length} {blocks.length === 1 ? 'block' : 'blocks'}
          </span>
          {verification?.tampering_detected && (
            <>
              <span className="rounded-md border border-rose-300 bg-rose-100 px-2.5 py-1 text-xs font-bold text-rose-800">
                🚨 {brokenSet.size} Direct Broken
              </span>
              <span className="rounded-md border border-amber-300 bg-amber-100 px-2.5 py-1 text-xs font-semibold text-amber-900">
                ⚠ {downstreamSet.size} Downstream Impacted
              </span>
              {firstBrokenIndex !== null && (
                <button
                  type="button"
                  onClick={() => handleFocusNode(firstBrokenIndex)}
                  className="rounded-lg bg-rose-600 px-2.5 py-1 text-xs font-bold text-white shadow-xs transition duration-150 hover:bg-rose-700 active:scale-[0.98]"
                >
                  🎯 Jump to Broken #{firstBrokenIndex}
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {totalBlocks > 0 && (
        <div className="mb-5 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-800">
              🧩 Human vs. AI-Assisted Lineage Breakdown
            </span>
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
              <span className="text-emerald-700">
                Human: {humanCount} ({pct(humanCount)}%)
              </span>
              <span className="text-indigo-700">
                AI-Assisted: {aiCount} ({pct(aiCount)}%)
              </span>
              {unverifiedCount > 0 && (
                <span className="text-amber-700">
                  Unverified: {unverifiedCount} ({pct(unverifiedCount)}%)
                </span>
              )}
            </div>
          </div>
          <div className="mt-2.5 flex h-2.5 w-full overflow-hidden rounded-full bg-slate-200">
            {humanCount > 0 && (
              <div
                style={{ width: `${(humanCount / totalBlocks) * 100}%` }}
                className="bg-emerald-500 transition-all"
                title={`Human: ${humanCount}`}
              />
            )}
            {aiCount > 0 && (
              <div
                style={{ width: `${(aiCount / totalBlocks) * 100}%` }}
                className="bg-indigo-500 transition-all"
                title={`AI-Assisted: ${aiCount}`}
              />
            )}
            {unverifiedCount > 0 && (
              <div
                style={{ width: `${(unverifiedCount / totalBlocks) * 100}%` }}
                className="bg-amber-500 transition-all"
                title={`Unverified: ${unverifiedCount}`}
              />
            )}
          </div>
        </div>
      )}

      {totalBlocks > 0 && (
        <div className="mb-5 space-y-4">
          <LineageGraph
            blocks={blocks}
            forensics={forensics}
            focusedIndex={activeFocusedIndex}
            subtitle="Click any node to jump to its block card below."
            onNodeClick={handleFocusNode}
          />
          <SelectiveDisclosureChecker blocks={blocks} />

          <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3.5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="🔍 Search by block #, title, creator, file name, or hash..."
                aria-label="Search ledger blocks"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none sm:max-w-xs"
              />
              <div className="flex flex-wrap items-center gap-1.5">
                {filterPills.map((pill) => {
                  const active = modeFilter === pill.value
                  return (
                    <button
                      key={pill.value}
                      type="button"
                      onClick={() => setModeFilter(pill.value)}
                      className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                        active
                          ? 'border-emerald-500 bg-emerald-50 text-emerald-800 shadow-2xs'
                          : 'border-slate-200 bg-white text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {pill.label} ({pill.count})
                    </button>
                  )
                })}
              </div>
            </div>
            {(normalizedQuery || modeFilter !== 'all') && (
              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                <span>
                  Showing {filteredBlocks.length} of {totalBlocks} blocks
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('')
                    setModeFilter('all')
                  }}
                  className="font-medium text-indigo-600 hover:text-indigo-700"
                >
                  Clear filters
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {isLoading && blocks.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-8 text-center text-sm text-slate-500">
          Loading provenance ledger...
        </div>
      ) : blocks.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-10 text-center">
          <p className="text-sm font-medium text-slate-700">Ledger is currently empty</p>
          <p className="mt-1 text-xs text-slate-500">
            Sign in and upload a file or submit text (or seed demo data) to mint the{' '}
            <code className="rounded bg-slate-200/70 px-1 font-mono text-slate-700">GENESIS</code>{' '}
            block.
          </p>
        </div>
      ) : filteredBlocks.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-8 text-center">
          <p className="text-sm font-medium text-slate-700">No matching blocks</p>
          <p className="mt-1 text-xs text-slate-500">
            Try clearing your search query or authoring-mode filter.
          </p>
        </div>
      ) : (
        <ol className="relative space-y-4">
          {filteredBlocks.map(({ block, position }) => {
            const isGenesis = block.previous_hash === 'GENESIS'
            const prevBlock = position > 0 ? blocks[position - 1] : null
            const parentBlock = findParentBlock(blocks, block)
            const blockFindings = findingsByBlock.get(position) ?? []
            const isBroken = brokenSet.has(position)
            const isDownstreamImpacted = downstreamSet.has(position)
            const hasBrokenLink = blockFindings.some(
              (f) => f.issue_type === 'broken_parent_link',
            )

            const diffParent = resolveTextDiffParent(blocks, block, position)
            const diffSummary =
              diffParent && block.content && diffParent.content
                ? computeRevisionDiff(diffParent.content, block.content)
                : null
            const isDiffOpen = Boolean(expandedDiffs[position])

            const cardBorderClass = isBroken
              ? 'border-rose-300 border-l-4 border-l-rose-600 bg-rose-50/55 ring-1 ring-rose-300'
              : isDownstreamImpacted
                ? 'border-amber-300 border-l-4 border-l-amber-500 bg-amber-50/45 ring-1 ring-amber-200'
                : 'border-slate-200 bg-white hover:border-slate-300 shadow-xs'

            return (
              <li
                id={`ledger-block-${block.index}`}
                key={`${position}-${block.timestamp}`}
                className={`relative ${
                  activeFocusedIndex === block.index ? 'rounded-xl ring-2 ring-indigo-500/60' : ''
                }`}
              >
                {position > 0 && (
                  <div className="mb-2 flex flex-wrap items-center gap-2 pl-4 text-[11px] text-slate-500">
                    <span
                      className={`inline-block h-4 w-px ${
                        hasBrokenLink
                          ? 'bg-rose-400'
                          : isDownstreamImpacted
                            ? 'bg-amber-400'
                            : 'bg-slate-300'
                      }`}
                    />
                    {hasBrokenLink ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                        ✕ Broken Link to Block #{position - 1}
                      </span>
                    ) : isDownstreamImpacted ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 font-mono text-[10px] text-amber-800">
                        ⚠ Downstream of compromised ancestor
                      </span>
                    ) : parentBlock ? (
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 font-mono text-[10px] text-indigo-700">
                        ↳ Revision derived from Block #{parentBlock.index} (
                        {parentBlock.title || parentBlock.file_name || 'artifact'})
                      </span>
                    ) : (
                      <span className="font-mono text-[10px] text-slate-400">
                        ↳ Chained to Block #{position - 1} notary digest
                      </span>
                    )}
                  </div>
                )}

                <div className={`rounded-xl border p-4 transition ${cardBorderClass}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 pb-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-lg bg-slate-900 px-2.5 py-1 font-mono text-xs font-semibold text-white tabular-nums">
                        Block #{block.index}
                      </span>
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                          block.artifact_type === 'file'
                            ? 'border-violet-200 bg-violet-50 text-violet-700'
                            : 'border-slate-200 bg-slate-100 text-slate-700'
                        }`}
                      >
                        {block.artifact_type === 'file' ? 'FILE' : 'TEXT'}
                      </span>
                      <span className="text-sm font-semibold text-slate-900">
                        {block.title || block.file_name || 'Untitled Artifact'}
                      </span>
                      <span className="text-xs text-slate-500">by {block.creator_name}</span>
                      <AuthoringBadge mode={block.authoring_mode} />

                      {isBroken ? (
                        <span className="rounded-full border border-rose-300 bg-rose-100 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-800">
                          🚨 DIRECT BREAK
                        </span>
                      ) : isDownstreamImpacted ? (
                        <span className="rounded-full border border-amber-300 bg-amber-100 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase text-amber-900">
                          ⚠ CASCADE IMPACT
                        </span>
                      ) : (
                        <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-700">
                          ✅ Dual-Signed
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <time
                        dateTime={block.timestamp}
                        title={block.timestamp}
                        className="font-mono text-[11px] text-slate-500 tabular-nums"
                      >
                        {formatTimestamp(block.timestamp)}
                      </time>
                      <button
                        type="button"
                        onClick={() => onOpenCertificate(block.index)}
                        className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-medium text-indigo-700 transition duration-150 hover:bg-indigo-100 active:scale-[0.98]"
                      >
                        🪪 Certificate
                      </button>
                      <button
                        type="button"
                        onClick={() => onViewProof(block.index)}
                        className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-emerald-700 transition duration-150 hover:border-emerald-300 hover:bg-emerald-50 active:scale-[0.98]"
                      >
                        📜 Proof JSON
                      </button>
                    </div>
                  </div>

                  {blockFindings.length > 0 && (
                    <div className="mt-3 space-y-1.5 rounded-lg border border-rose-200 bg-rose-50 p-3">
                      <div className="flex flex-wrap gap-1.5">
                        {blockFindings.map((finding, idx) => (
                          <span
                            key={`${finding.issue_type}-${idx}`}
                            className="rounded border border-rose-300 bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-700"
                          >
                            {finding.issue_type}
                          </span>
                        ))}
                      </div>
                      {blockFindings.map((finding, idx) => (
                        <p key={`detail-${idx}`} className="text-xs text-rose-800">
                          • {finding.detail}
                        </p>
                      ))}
                    </div>
                  )}

                  {!isBroken && isDownstreamImpacted && (
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50/90 px-3 py-2 text-xs text-amber-900">
                      <span>
                        ⚠ Cascading chain impact: Block #{block.index} inherits an untrusted
                        ancestor chain{' '}
                        {firstBrokenIndex !== null
                          ? `(root break at Block #${firstBrokenIndex})`
                          : ''}
                        .
                      </span>
                      {firstBrokenIndex !== null && (
                        <button
                          type="button"
                          onClick={() => handleFocusNode(firstBrokenIndex)}
                          className="rounded border border-amber-300 bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-900 transition hover:bg-amber-100"
                        >
                          Inspect Root #{firstBrokenIndex}
                        </button>
                      )}
                    </div>
                  )}

                  {block.artifact_type === 'file' && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-violet-200 bg-violet-50/70 px-3 py-2 text-xs">
                      <span className="font-mono font-semibold text-violet-800">
                        {block.file_name}
                      </span>
                      <span className="text-slate-400">•</span>
                      <span className="font-mono text-[11px] text-slate-700">
                        {formatBytes(block.file_size)}
                      </span>
                      <span className="text-slate-400">•</span>
                      <span className="font-mono text-[11px] text-slate-500">
                        {block.mime_type || 'application/octet-stream'}
                      </span>
                    </div>
                  )}

                  {block.notes && (
                    <p className="mt-2.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-700">
                      {block.notes}
                    </p>
                  )}

                  {block.parent_hash && (
                    <div className="mt-3 rounded-xl border border-indigo-200 bg-indigo-50/45 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-semibold text-indigo-900">
                            🧬 Parent Lineage Link &amp; Metadata Diff
                          </span>
                          {parentBlock ? (
                            <span className="rounded-full border border-indigo-200 bg-white px-2 py-0.5 font-mono text-[10px] font-medium text-indigo-700">
                              parent_hash → Block #{parentBlock.index}.
                              {describeParentLinkTarget(parentBlock, block.parent_hash)}
                            </span>
                          ) : (
                            <span className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[10px] text-amber-800">
                              Parent hash outside loaded view
                            </span>
                          )}
                        </div>
                        {parentBlock && (
                          <button
                            type="button"
                            onClick={() => handleFocusNode(parentBlock.index)}
                            className="rounded-lg border border-indigo-200 bg-white px-2.5 py-1 text-[11px] font-medium text-indigo-700 transition hover:bg-indigo-100"
                          >
                            ↑ Jump to Parent #{parentBlock.index}
                          </button>
                        )}
                      </div>

                      {parentBlock ? (
                        <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
                          {[
                            {
                              label: 'Authoring Mode',
                              parentVal: parentBlock.authoring_mode,
                              currentVal: block.authoring_mode,
                              changed: parentBlock.authoring_mode !== block.authoring_mode,
                            },
                            {
                              label: 'Creator',
                              parentVal: parentBlock.creator_name,
                              currentVal: block.creator_name,
                              changed: parentBlock.creator_id !== block.creator_id,
                            },
                            {
                              label: 'Artifact Meta',
                              parentVal: describeArtifactMetadata(parentBlock),
                              currentVal: describeArtifactMetadata(block),
                              changed:
                                describeArtifactMetadata(parentBlock) !==
                                describeArtifactMetadata(block),
                            },
                            {
                              label: 'Notes / Policy',
                              parentVal: resolveNotesSummary(parentBlock),
                              currentVal: resolveNotesSummary(block),
                              changed:
                                resolveNotesSummary(parentBlock) !== resolveNotesSummary(block),
                            },
                            {
                              label: 'Hash Linkage',
                              parentVal: `Parent sig ${parentBlock.signature_or_digest.slice(0, 10)}…`,
                              currentVal:
                                prevBlock && block.previous_hash === prevBlock.signature_or_digest
                                  ? `Linked to #${prevBlock.index} + parent #${parentBlock.index}`
                                  : isGenesis
                                    ? 'GENESIS'
                                    : 'Chain link mismatch',
                              changed: Boolean(
                                prevBlock && block.previous_hash !== prevBlock.signature_or_digest,
                              ),
                            },
                          ].map((row) => (
                            <div
                              key={row.label}
                              className={`rounded-lg border p-2 text-[11px] ${
                                row.changed
                                  ? 'border-indigo-200 bg-white'
                                  : 'border-slate-200/80 bg-white/80'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-1">
                                <span className="font-semibold text-slate-700">{row.label}</span>
                                <span
                                  className={`rounded px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${
                                    row.changed
                                      ? 'bg-indigo-100 text-indigo-700'
                                      : 'bg-slate-100 text-slate-500'
                                  }`}
                                >
                                  {row.changed ? 'Changed' : 'Same'}
                                </span>
                              </div>
                              <div className="mt-1 truncate font-mono text-[10px] text-slate-400">
                                P: {row.parentVal}
                              </div>
                              <div className="truncate font-mono text-[10px] font-medium text-slate-800">
                                C: {row.currentVal}
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="mt-2 break-all rounded-lg border border-indigo-200/70 bg-white px-2.5 py-1.5 font-mono text-[10px] text-slate-600">
                          Referenced parent_hash: {block.parent_hash}
                        </p>
                      )}
                    </div>
                  )}

                  {diffSummary && diffParent && (
                    <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50/80 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-medium text-slate-800">
                            Revision Diff vs Block #{diffParent.index}
                          </span>
                          <span className="rounded bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-800">
                            +{diffSummary.addedLines} lines (+{diffSummary.addedWords} words)
                          </span>
                          <span className="rounded bg-rose-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-rose-800">
                            -{diffSummary.removedLines} lines (-{diffSummary.removedWords} words)
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => toggleDiff(position)}
                          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                        >
                          {isDiffOpen ? 'Hide Diff' : 'Inspect Revision Diff'}
                        </button>
                      </div>

                      {isDiffOpen && (
                        <div className="mt-3 max-h-56 overflow-auto rounded-lg border border-slate-200 bg-white p-2 font-mono text-[11px]">
                          {diffSummary.lines.map((line, lineIdx) => (
                            <div
                              key={lineIdx}
                              className={`whitespace-pre-wrap px-2 py-0.5 ${
                                line.kind === 'added'
                                  ? 'bg-emerald-50 text-emerald-800'
                                  : line.kind === 'removed'
                                    ? 'bg-rose-50 text-rose-800 line-through'
                                    : 'text-slate-600'
                              }`}
                            >
                              {line.kind === 'added' ? '+ ' : line.kind === 'removed' ? '- ' : '  '}
                              {line.text || ' '}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <dl className="mt-3 space-y-2.5 text-xs">
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div>
                        <dt className="font-mono text-slate-500">creator_id</dt>
                        <dd className="mt-0.5 truncate rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-700">
                          {block.creator_id}
                        </dd>
                      </div>
                      <div>
                        <dt className="flex items-center justify-between text-slate-500">
                          <span className="font-mono">creator_public_key</span>
                          <CopyButton
                            value={block.creator_public_key}
                            title="Copy creator public key"
                          />
                        </dt>
                        <dd className="mt-0.5 truncate rounded-lg border border-indigo-200/70 bg-indigo-50/50 px-2.5 py-1.5 font-mono text-[11px] text-indigo-700 tabular-nums">
                          {block.creator_public_key}
                        </dd>
                      </div>
                    </div>

                    <div>
                      <dt className="flex items-center justify-between text-slate-500">
                        <span className="font-mono">artifact_hash</span>
                        <div className="flex items-center gap-2">
                          {position === blocks.length - 1 && (
                            <button
                              type="button"
                              onClick={() => onSelectParentHash(block.artifact_hash)}
                              className="text-[11px] font-medium text-indigo-600 hover:text-indigo-700"
                            >
                              Link as parent_hash
                            </button>
                          )}
                          <CopyButton value={block.artifact_hash} title="Copy artifact SHA-256" />
                        </div>
                      </dt>
                      <dd className="mt-0.5 break-all rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-800 tabular-nums">
                        {block.artifact_hash}
                      </dd>
                    </div>

                    <div>
                      <dt className="flex items-center justify-between text-slate-500">
                        <span className="font-mono">previous_hash</span>
                        <div className="flex items-center gap-2">
                          {isGenesis && (
                            <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700">
                              ROOT
                            </span>
                          )}
                          <CopyButton value={block.previous_hash} title="Copy previous hash" />
                        </div>
                      </dt>
                      <dd
                        className={`mt-0.5 break-all rounded-lg border px-2.5 py-1.5 font-mono text-[11px] tabular-nums ${
                          prevBlock && block.previous_hash !== prevBlock.signature_or_digest
                            ? 'border-rose-200 bg-rose-50 text-rose-700'
                            : isGenesis
                              ? 'border-indigo-200 bg-indigo-50/70 text-indigo-700'
                              : 'border-slate-200 bg-slate-50 text-slate-700'
                        }`}
                      >
                        {block.previous_hash}
                      </dd>
                    </div>

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div>
                        <dt className="flex items-center justify-between text-slate-500">
                          <span className="font-mono">creator_signature</span>
                          <CopyButton
                            value={block.creator_signature}
                            title="Copy creator Ed25519 signature"
                          />
                        </dt>
                        <dd className="mt-0.5 truncate rounded-lg border border-indigo-200/70 bg-indigo-50/50 px-2.5 py-1.5 font-mono text-[11px] text-indigo-700 tabular-nums">
                          {block.creator_signature}
                        </dd>
                      </div>
                      <div>
                        <dt className="flex items-center justify-between text-slate-500">
                          <span className="font-mono">notary signature_or_digest</span>
                          <CopyButton
                            value={block.signature_or_digest}
                            title="Copy notary signature digest"
                          />
                        </dt>
                        <dd className="mt-0.5 truncate rounded-lg border border-emerald-200/80 bg-emerald-50/60 px-2.5 py-1.5 font-mono text-[11px] text-emerald-700 tabular-nums">
                          {block.signature_or_digest}
                        </dd>
                      </div>
                    </div>
                  </dl>

                  <BlockAttestations
                    blockIndex={block.index}
                    attestations={block.attestations ?? []}
                    currentUser={currentUser}
                    onAttested={onAttested}
                    onOpenAuth={onOpenAuth}
                  />
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}
