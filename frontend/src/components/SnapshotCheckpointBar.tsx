import { useState } from 'react'
import type { LedgerSnapshotResponse } from '../types/provenance'

const CHECKPOINT_STORAGE_KEY = 'provenance_snapshot_checkpoint_v1'

interface SavedCheckpoint {
  savedAt: string
  snapshot: LedgerSnapshotResponse
}

interface SnapshotCheckpointBarProps {
  snapshot: LedgerSnapshotResponse
}

function loadSavedCheckpoint(): SavedCheckpoint | null {
  try {
    const raw = localStorage.getItem(CHECKPOINT_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as SavedCheckpoint
    if (
      parsed &&
      typeof parsed.savedAt === 'string' &&
      parsed.snapshot &&
      typeof parsed.snapshot.chain_length === 'number'
    ) {
      return parsed
    }
  } catch {
    // Ignore malformed or restricted storage.
  }
  return null
}

function persistCheckpoint(checkpoint: SavedCheckpoint | null) {
  try {
    if (checkpoint) {
      localStorage.setItem(CHECKPOINT_STORAGE_KEY, JSON.stringify(checkpoint))
    } else {
      localStorage.removeItem(CHECKPOINT_STORAGE_KEY)
    }
  } catch {
    // Ignore storage quota or security restrictions.
  }
}

function formatDelta(current: number, previous: number): string {
  const diff = current - previous
  if (diff > 0) return `+${diff}`
  return String(diff)
}

export function SnapshotCheckpointBar({ snapshot }: SnapshotCheckpointBarProps) {
  const [checkpoint, setCheckpoint] = useState<SavedCheckpoint | null>(() =>
    loadSavedCheckpoint(),
  )
  const [showDiff, setShowDiff] = useState(false)

  function handleSaveCheckpoint() {
    const next: SavedCheckpoint = {
      savedAt: new Date().toISOString(),
      snapshot,
    }
    persistCheckpoint(next)
    setCheckpoint(next)
    setShowDiff(true)
  }

  function handleClearCheckpoint() {
    persistCheckpoint(null)
    setCheckpoint(null)
    setShowDiff(false)
  }

  const base = checkpoint?.snapshot
  const chainDelta = base ? snapshot.chain_length - base.chain_length : 0
  const textDelta = base ? snapshot.text_blocks - base.text_blocks : 0
  const fileDelta = base ? snapshot.file_blocks - base.file_blocks : 0
  const activeKeyDelta = base ? snapshot.active_creator_keys - base.active_creator_keys : 0
  const revokedKeyDelta = base ? snapshot.revoked_creator_keys - base.revoked_creator_keys : 0

  const humanBase = base?.authoring_breakdown.human ?? 0
  const aiBase = base?.authoring_breakdown.ai_assisted ?? 0
  const unverifiedBase = base?.authoring_breakdown.unverified ?? 0
  const humanLive = snapshot.authoring_breakdown.human ?? 0
  const aiLive = snapshot.authoring_breakdown.ai_assisted ?? 0
  const unverifiedLive = snapshot.authoring_breakdown.unverified ?? 0

  const baseBrokenCount = base?.forensics.broken_indices.length ?? 0
  const liveBrokenCount = snapshot.forensics.broken_indices.length
  const baseImpactedCount = base?.forensics.downstream_impacted_indices.length ?? 0
  const liveImpactedCount = snapshot.forensics.downstream_impacted_indices.length

  const hasChanges = Boolean(
    base &&
      (chainDelta !== 0 ||
        textDelta !== 0 ||
        fileDelta !== 0 ||
        activeKeyDelta !== 0 ||
        revokedKeyDelta !== 0 ||
        humanLive !== humanBase ||
        aiLive !== aiBase ||
        unverifiedLive !== unverifiedBase ||
        snapshot.is_valid !== base.is_valid ||
        snapshot.tampering_detected !== base.tampering_detected ||
        liveBrokenCount !== baseBrokenCount ||
        liveImpactedCount !== baseImpactedCount ||
        snapshot.latest_artifact_hash !== base.latest_artifact_hash),
  )

  const integrityDegraded = Boolean(
    base &&
      ((base.is_valid && !snapshot.is_valid) ||
        liveBrokenCount > baseBrokenCount ||
        liveImpactedCount > baseImpactedCount),
  )

  return (
    <div className="rounded-xl border border-slate-200 bg-white px-4 py-2.5 shadow-2xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-600">
          <span className="font-semibold text-slate-800">📊 Snapshot:</span>
          <span>chain={snapshot.chain_length}</span>
          <span>text_blocks={snapshot.text_blocks}</span>
          <span>file_blocks={snapshot.file_blocks}</span>
          <span className="text-emerald-700">active_keys={snapshot.active_creator_keys}</span>
          <span className="text-amber-700">revoked_keys={snapshot.revoked_creator_keys}</span>
          {snapshot.latest_block_index !== null && (
            <span className="truncate text-slate-500">
              latest=#{snapshot.latest_block_index} ({snapshot.latest_artifact_hash?.slice(0, 12)}…)
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {checkpoint && (
            <span
              className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                integrityDegraded
                  ? 'border-rose-200 bg-rose-50 text-rose-700'
                  : hasChanges
                    ? 'border-indigo-200 bg-indigo-50 text-indigo-700'
                    : 'border-emerald-200 bg-emerald-50 text-emerald-700'
              }`}
            >
              {integrityDegraded
                ? '🚨 Integrity Shift vs Checkpoint'
                : hasChanges
                  ? `Δ ${chainDelta >= 0 ? `+${chainDelta}` : chainDelta} blocks since checkpoint`
                  : '✅ Matches Checkpoint'}
            </span>
          )}

          <button
            type="button"
            onClick={handleSaveCheckpoint}
            className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-medium text-indigo-700 transition hover:bg-indigo-100"
          >
            {checkpoint ? '📌 Update Checkpoint' : '📌 Save Checkpoint'}
          </button>

          {checkpoint && (
            <>
              <button
                type="button"
                onClick={() => setShowDiff((prev) => !prev)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100"
              >
                {showDiff ? 'Hide Snapshot Diff' : '🔍 Snapshot Diff'}
              </button>
              <button
                type="button"
                onClick={handleClearCheckpoint}
                className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-500 transition hover:bg-slate-100 hover:text-slate-700"
              >
                Clear
              </button>
            </>
          )}
        </div>
      </div>

      {checkpoint && base && showDiff && (
        <div className="mt-3 border-t border-slate-200/80 pt-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span className="font-semibold text-slate-700">
              🧭 Checkpoint vs. Live Snapshot Diff
            </span>
            <span className="font-mono">
              Saved: {new Date(checkpoint.savedAt).toLocaleString()}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-700">Chain Length</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    chainDelta !== 0
                      ? 'bg-indigo-100 text-indigo-700'
                      : 'bg-slate-200/70 text-slate-600'
                  }`}
                >
                  Δ {formatDelta(snapshot.chain_length, base.chain_length)}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                Checkpoint: {base.chain_length} → Live: {snapshot.chain_length}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-700">Text / File Blocks</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    textDelta !== 0 || fileDelta !== 0
                      ? 'bg-indigo-100 text-indigo-700'
                      : 'bg-slate-200/70 text-slate-600'
                  }`}
                >
                  {formatDelta(snapshot.text_blocks, base.text_blocks)}T /{' '}
                  {formatDelta(snapshot.file_blocks, base.file_blocks)}F
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                Text {base.text_blocks}→{snapshot.text_blocks} • File {base.file_blocks}→
                {snapshot.file_blocks}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-700">Authoring Modes</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    humanLive !== humanBase ||
                    aiLive !== aiBase ||
                    unverifiedLive !== unverifiedBase
                      ? 'bg-indigo-100 text-indigo-700'
                      : 'bg-slate-200/70 text-slate-600'
                  }`}
                >
                  {formatDelta(humanLive, humanBase)}H / {formatDelta(aiLive, aiBase)}AI
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                H:{humanLive} • AI:{aiLive} • Unv:{unverifiedLive}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-700">Creator Keys</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    activeKeyDelta !== 0 || revokedKeyDelta !== 0
                      ? 'bg-amber-100 text-amber-800'
                      : 'bg-slate-200/70 text-slate-600'
                  }`}
                >
                  {formatDelta(snapshot.active_creator_keys, base.active_creator_keys)}A /{' '}
                  {formatDelta(snapshot.revoked_creator_keys, base.revoked_creator_keys)}R
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                Active {base.active_creator_keys}→{snapshot.active_creator_keys} • Revoked{' '}
                {base.revoked_creator_keys}→{snapshot.revoked_creator_keys}
              </div>
            </div>

            <div
              className={`rounded-lg border p-2.5 text-[11px] ${
                snapshot.tampering_detected || !snapshot.is_valid
                  ? 'border-rose-200 bg-rose-50/80'
                  : 'border-emerald-200 bg-emerald-50/70'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-800">Forensics / Valid</span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    snapshot.is_valid && !snapshot.tampering_detected
                      ? 'bg-white text-emerald-700'
                      : 'bg-white text-rose-700'
                  }`}
                >
                  {snapshot.is_valid && !snapshot.tampering_detected ? 'VALID' : 'TAMPERED'}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-600">
                Broken {baseBrokenCount}→{liveBrokenCount} • Impacted {baseImpactedCount}→
                {liveImpactedCount}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
