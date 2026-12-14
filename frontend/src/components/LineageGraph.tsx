import type { ForensicsReport, LedgerBlock } from '../types/provenance'

interface LineageGraphProps {
  blocks: LedgerBlock[]
  forensics?: ForensicsReport | null
  focusedIndex?: number | null
  title?: string
  subtitle?: string
  onNodeClick: (blockIndex: number) => void
}

function findParentIndex(blocks: LedgerBlock[], block: LedgerBlock): number | null {
  if (!block.parent_hash) return null
  const parent = blocks.find(
    (candidate) =>
      candidate.index < block.index &&
      (candidate.artifact_hash === block.parent_hash ||
        candidate.signature_or_digest === block.parent_hash ||
        candidate.creator_signature === block.parent_hash),
  )
  return parent ? parent.index : null
}

const MODE_DOT: Record<string, string> = {
  human: 'bg-emerald-500',
  ai_assisted: 'bg-indigo-500',
  unverified: 'bg-amber-500',
}

const MODE_RING: Record<string, string> = {
  human: 'border-emerald-200 hover:border-emerald-400',
  ai_assisted: 'border-indigo-200 hover:border-indigo-400',
  unverified: 'border-amber-200 hover:border-amber-400',
}

export function LineageGraph({
  blocks,
  forensics,
  focusedIndex = null,
  title = '🧬 Interactive Parent-Child Lineage Graph',
  subtitle = 'Click any node to focus or open its cryptographic certificate.',
  onNodeClick,
}: LineageGraphProps) {
  if (blocks.length === 0) {
    return null
  }

  const brokenSet = new Set(forensics?.broken_indices ?? [])
  const impactedSet = new Set(forensics?.downstream_impacted_indices ?? [])

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/80 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-800">
            {title}
          </h3>
          <p className="text-[11px] text-slate-500">{subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[10px] font-medium text-slate-600">
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-emerald-500" /> Human
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-indigo-500" /> AI-Assisted
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-amber-500" /> Unverified
          </span>
        </div>
      </div>

      <div className="flex items-center gap-2 overflow-x-auto pb-2">
        {blocks.map((block, pos) => {
          const parentIdx = findParentIndex(blocks, block)
          const isBroken = brokenSet.has(block.index)
          const isImpacted = impactedSet.has(block.index)
          const isFocused = focusedIndex === block.index

          const cardClasses = isBroken
            ? 'border-rose-300 bg-rose-50 text-rose-900'
            : isImpacted
              ? 'border-amber-300 bg-amber-50 text-amber-900'
              : `${MODE_RING[block.authoring_mode] ?? 'border-slate-200'} bg-white text-slate-900 shadow-xs`

          return (
            <div key={block.index} className="flex shrink-0 items-center gap-2">
              {pos > 0 && (
                <div className="flex flex-col items-center">
                  <svg
                    width="38"
                    height="20"
                    viewBox="0 0 38 20"
                    fill="none"
                    aria-hidden="true"
                    className={
                      isBroken
                        ? 'text-rose-500'
                        : parentIdx !== null
                          ? 'text-indigo-500'
                          : 'text-slate-400'
                    }
                  >
                    <line
                      x1="2"
                      y1="10"
                      x2="30"
                      y2="10"
                      stroke="currentColor"
                      strokeWidth="1.75"
                      strokeDasharray={parentIdx !== null ? undefined : '3 3'}
                    />
                    <path d="M28 5L36 10L28 15V5Z" fill="currentColor" />
                  </svg>
                  <span className="font-mono text-[9px] text-slate-500">
                    {parentIdx !== null ? `from #${parentIdx}` : 'chain'}
                  </span>
                </div>
              )}

              <button
                type="button"
                onClick={() => onNodeClick(block.index)}
                className={`group relative w-44 rounded-xl border p-3 text-left transition ${cardClasses} ${
                  isFocused ? 'ring-2 ring-indigo-500/70' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold">
                    <span
                      className={`h-2 w-2 rounded-full ${
                        isBroken
                          ? 'bg-rose-500'
                          : isImpacted
                            ? 'bg-amber-500'
                            : (MODE_DOT[block.authoring_mode] ?? 'bg-slate-400')
                      }`}
                    />
                    #{block.index}
                  </span>
                  <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-600">
                    {isBroken ? 'TAMPERED' : isImpacted ? 'IMPACTED' : block.artifact_type}
                  </span>
                </div>
                <div className="mt-1.5 truncate text-xs font-semibold">
                  {block.title || block.file_name || 'Untitled'}
                </div>
                <div className="mt-0.5 truncate text-[11px] text-slate-500">
                  {block.creator_name}
                </div>
                <div className="mt-1 font-mono text-[9px] text-slate-400 group-hover:text-slate-600">
                  {block.authoring_mode} • {block.artifact_hash.slice(0, 10)}…
                </div>
              </button>
            </div>
          )
        })}
      </div>
    </div>
  )
}
