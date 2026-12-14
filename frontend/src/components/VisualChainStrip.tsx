import type { ForensicsReport, LedgerBlock } from '../types/provenance'
import { AuthoringBadge } from './AuthoringBadge'
import { CopyButton } from './CopyButton'

interface VisualChainStripProps {
  blocks: LedgerBlock[]
  forensics?: ForensicsReport | null
  selectedBlockIndex?: number | null
  onSelectBlock: (blockIndex: number) => void
  onViewProof: (blockIndex: number) => void
}

export function VisualChainStrip({
  blocks,
  forensics,
  selectedBlockIndex = null,
  onSelectBlock,
  onViewProof,
}: VisualChainStripProps) {
  if (blocks.length === 0) {
    return null
  }

  const brokenList = forensics?.broken_indices ?? []
  const impactedList = forensics?.downstream_impacted_indices ?? []
  const brokenSet = new Set(brokenList)
  const impactedSet = new Set(impactedList)
  const firstBrokenIndex = brokenList.length > 0 ? Math.min(...brokenList) : null
  const verifiedCount = Math.max(
    0,
    blocks.filter((b) => !brokenSet.has(b.index) && !impactedSet.has(b.index)).length,
  )

  const issueTypesByBlock = new Map<number, string[]>()
  for (const finding of forensics?.findings ?? []) {
    const arr = issueTypesByBlock.get(finding.block_index) ?? []
    if (!arr.includes(finding.issue_type)) {
      arr.push(finding.issue_type)
    }
    issueTypesByBlock.set(finding.block_index, arr)
  }

  return (
    <section
      className={`rounded-2xl border p-5 shadow-sm transition ${
        brokenSet.size > 0
          ? 'border-rose-200 bg-rose-50/25'
          : 'border-slate-200/90 bg-white/95'
      }`}
    >
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            ⛓️ Visual Hash-Chain Linkage Strip
          </h3>
          <p className="text-xs text-slate-500">
            Cryptographic <code className="font-mono text-slate-700">previous_hash</code> →{' '}
            <code className="font-mono text-slate-700">block_hash</code> chain links across blocks.
            Click any node to jump to its details.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] tabular-nums">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-semibold text-emerald-700">
            <span className="h-2 w-2 rounded-full bg-emerald-500" /> {verifiedCount} Intact
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-semibold ${
              brokenSet.size > 0
                ? 'border-rose-300 bg-rose-100 text-rose-800'
                : 'border-slate-200 bg-slate-50 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-full bg-rose-600" /> {brokenSet.size} Direct Break
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-semibold ${
              impactedSet.size > 0
                ? 'border-amber-300 bg-amber-100 text-amber-900'
                : 'border-slate-200 bg-slate-50 text-slate-500'
            }`}
          >
            <span className="h-2 w-2 rounded-full bg-amber-500" /> {impactedSet.size} Cascade Impact
          </span>
          {firstBrokenIndex !== null && (
            <button
              type="button"
              onClick={() => onSelectBlock(firstBrokenIndex)}
              className="rounded-lg bg-rose-600 px-2.5 py-1 text-[10px] font-bold text-white shadow-xs transition duration-150 hover:bg-rose-700 active:scale-[0.98]"
            >
              🎯 Focus First Broken (#{firstBrokenIndex})
            </button>
          )}
        </div>
      </div>

      <div className="flex items-stretch gap-2 overflow-x-auto pb-2 pt-1">
        {blocks.map((block, idx) => {
          const prevBlock = idx > 0 ? blocks[idx - 1] : null
          const directLinkValid =
            idx === 0
              ? block.previous_hash === 'GENESIS'
              : Boolean(prevBlock && block.previous_hash === prevBlock.signature_or_digest)
          const isBroken = brokenSet.has(block.index)
          const isImpacted = impactedSet.has(block.index) && !isBroken
          const blockIssueTypes = issueTypesByBlock.get(block.index) ?? []
          const isLinkBroken = !directLinkValid || blockIssueTypes.includes('broken_parent_link')
          const isSelected = selectedBlockIndex === block.index

          const connectorBroken =
            idx > 0 &&
            (isLinkBroken || brokenSet.has(prevBlock?.index ?? -1) || isBroken)
          const connectorImpacted =
            !connectorBroken &&
            idx > 0 &&
            (isImpacted || impactedSet.has(prevBlock?.index ?? -1))

          return (
            <div key={`${block.index}-${block.timestamp}`} className="flex items-center gap-2">
              {idx > 0 && (
                <div className="flex shrink-0 flex-col items-center justify-center px-0.5">
                  <div
                    className={`flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[9px] font-bold uppercase tabular-nums ${
                      connectorBroken
                        ? 'border-rose-300 bg-rose-100 text-rose-800'
                        : connectorImpacted
                          ? 'border-amber-300 bg-amber-100 text-amber-900'
                          : 'border-emerald-200 bg-emerald-50 text-emerald-700'
                    }`}
                  >
                    <span>
                      {connectorBroken
                        ? '✕ ROOT BREAK'
                        : connectorImpacted
                          ? '⚠ CASCADE'
                          : '→ LINKED'}
                    </span>
                  </div>
                  <div
                    className={`mt-1 w-10 ${
                      connectorBroken
                        ? 'border-t-2 border-dashed border-rose-500'
                        : connectorImpacted
                          ? 'h-0.5 rounded-full bg-amber-400'
                          : 'h-0.5 rounded-full bg-emerald-500'
                    }`}
                  />
                </div>
              )}

              <div
                role="button"
                tabIndex={0}
                onClick={() => onSelectBlock(block.index)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onSelectBlock(block.index)
                  }
                }}
                className={`group w-64 shrink-0 cursor-pointer rounded-xl border p-3 text-left transition duration-150 active:scale-[0.99] ${
                  isBroken
                    ? 'border-rose-300 border-l-4 border-l-rose-600 bg-rose-50/85 ring-1 ring-rose-300'
                    : isImpacted
                      ? 'border-amber-300 border-l-4 border-l-amber-500 bg-amber-50/65'
                      : isSelected
                        ? 'border-indigo-400 bg-indigo-50/40 ring-2 ring-indigo-500/30 shadow-sm'
                        : 'border-slate-200 bg-slate-50/70 hover:border-slate-300 hover:bg-white hover:shadow-xs'
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <span
                      className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-bold tabular-nums ${
                        isBroken
                          ? 'bg-rose-700 text-white'
                          : isImpacted
                            ? 'bg-amber-700 text-white'
                            : 'bg-slate-900 text-white'
                      }`}
                    >
                      #{block.index}
                    </span>
                    {idx === 0 && (
                      <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-indigo-700">
                        GENESIS
                      </span>
                    )}
                    {isBroken ? (
                      <span className="rounded bg-rose-200/80 px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase text-rose-900">
                        Direct Break
                      </span>
                    ) : isImpacted ? (
                      <span className="rounded bg-amber-200/80 px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase text-amber-900">
                        Cascade
                      </span>
                    ) : null}
                  </div>
                  <AuthoringBadge mode={block.authoring_mode} />
                </div>

                {isBroken && blockIssueTypes.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {blockIssueTypes.map((issue) => (
                      <span
                        key={issue}
                        className="rounded border border-rose-300 bg-white px-1.5 py-0.5 font-mono text-[9px] font-semibold text-rose-700"
                      >
                        {issue}
                      </span>
                    ))}
                  </div>
                )}

                <div className="mt-2 truncate text-xs font-semibold text-slate-900">
                  {block.title || block.file_name || 'Untitled Artifact'}
                </div>
                <div className="truncate text-[11px] text-slate-500">by {block.creator_name}</div>

                <div className="mt-2.5 space-y-1.5 border-t border-slate-200/80 pt-2 font-mono text-[10px] tabular-nums">
                  <div className="flex items-center justify-between gap-1 text-slate-500">
                    <span className="truncate">
                      prev:{' '}
                      <span className={isLinkBroken ? 'font-bold text-rose-700' : 'text-slate-700'}>
                        {block.previous_hash === 'GENESIS'
                          ? 'GENESIS'
                          : `${block.previous_hash.slice(0, 10)}…`}
                      </span>
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-1 text-slate-500">
                    <span className="truncate">
                      seal:{' '}
                      <span className="text-emerald-700">
                        {block.signature_or_digest.slice(0, 10)}…
                      </span>
                    </span>
                    <CopyButton
                      value={block.signature_or_digest}
                      label="Sig"
                      title="Copy block notary seal digest"
                    />
                  </div>
                </div>

                <div className="mt-2 flex items-center justify-between border-t border-slate-200/60 pt-2">
                  <span className="text-[10px] font-medium text-indigo-600 group-hover:text-indigo-700">
                    Focus Card →
                  </span>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onViewProof(block.index)
                    }}
                    className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 transition hover:border-emerald-300 hover:bg-emerald-50 hover:text-emerald-700 active:scale-[0.97]"
                  >
                    Receipt
                  </button>
                </div>
              </div>
            </div>
          )
        })}
      </div>
    </section>
  )
}
