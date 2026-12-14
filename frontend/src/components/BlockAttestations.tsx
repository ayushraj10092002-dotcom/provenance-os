import { useState, type FormEvent } from 'react'
import { attestBlock } from '../api/client'
import type { AttestationRole, BlockAttestation, UserProfile } from '../types/provenance'

const ROLE_STYLES: Record<AttestationRole, { label: string; classes: string }> = {
  reviewer: {
    label: 'Reviewer',
    classes: 'border-sky-200 bg-sky-50 text-sky-700',
  },
  co_author: {
    label: 'Co-Author',
    classes: 'border-violet-200 bg-violet-50 text-violet-700',
  },
  notary_witness: {
    label: 'Notary Witness',
    classes: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  },
}

interface BlockAttestationsProps {
  blockIndex: number
  attestations: BlockAttestation[]
  currentUser?: UserProfile | null
  onAttested?: () => Promise<void>
  onOpenAuth?: () => void
}

export function BlockAttestations({
  blockIndex,
  attestations,
  currentUser = null,
  onAttested,
  onOpenAuth,
}: BlockAttestationsProps) {
  const [isFormOpen, setIsFormOpen] = useState(false)
  const [role, setRole] = useState<AttestationRole>('reviewer')
  const [note, setNote] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setIsSubmitting(true)
    setErrorMessage(null)
    try {
      await attestBlock(blockIndex, {
        attestation_role: role,
        note: note.trim() || null,
      })
      setNote('')
      setIsFormOpen(false)
      if (onAttested) {
        await onAttested()
      }
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to co-attest block.')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50/80 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs">
          <span className="font-semibold text-slate-800">
            ✍️ Co-Attestations ({attestations.length})
          </span>
          {attestations.length > 0 && (
            <span className="font-mono text-[10px] text-slate-500">
              {attestations.filter((a) => a.signature_valid).length}/{attestations.length} valid
              signatures
            </span>
          )}
        </div>

        {currentUser ? (
          <button
            type="button"
            onClick={() => {
              setIsFormOpen((prev) => !prev)
              setErrorMessage(null)
            }}
            className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-medium text-indigo-700 transition hover:bg-indigo-100"
          >
            {isFormOpen ? 'Cancel' : '✍️ Co-Sign / Attest Block'}
          </button>
        ) : (
          onOpenAuth && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="text-[11px] font-medium text-indigo-600 hover:text-indigo-700"
            >
              Sign in to co-attest
            </button>
          )
        )}
      </div>

      {isFormOpen && currentUser && (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="mt-3 space-y-2.5 border-t border-slate-200 pt-3"
        >
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <label className="block space-y-1">
              <span className="text-[11px] text-slate-600">Attestation Role</span>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value as AttestationRole)}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-indigo-500 focus:outline-none"
              >
                <option value="reviewer">Reviewer</option>
                <option value="co_author">Co-Author</option>
                <option value="notary_witness">Notary Witness</option>
              </select>
            </label>
            <label className="block space-y-1 sm:col-span-2">
              <span className="text-[11px] text-slate-600">Attestation Note (optional)</span>
              <input
                type="text"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="e.g. Peer-reviewed methodology and verified original dataset"
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none"
              />
            </label>
          </div>

          {errorMessage && (
            <p className="rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs text-rose-700">
              {errorMessage}
            </p>
          )}

          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] text-slate-500">
              Signing as {currentUser.name} (FP:{currentUser.key_fingerprint.slice(0, 8)})
            </span>
            <button
              type="submit"
              disabled={isSubmitting}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700 disabled:opacity-50"
            >
              {isSubmitting ? 'Signing...' : 'Submit Ed25519 Counter-Signature'}
            </button>
          </div>
        </form>
      )}

      {attestations.length > 0 && (
        <ul className="mt-2.5 space-y-2">
          {attestations.map((att) => {
            const roleMeta = ROLE_STYLES[att.attestation_role] ?? ROLE_STYLES.reviewer
            return (
              <li
                key={att.id}
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-slate-900">{att.attester_name}</span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${roleMeta.classes}`}
                    >
                      {roleMeta.label}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      FP:{att.attester_key_fingerprint.slice(0, 10)}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                        att.signature_valid
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                          : 'border-rose-200 bg-rose-50 text-rose-700'
                      }`}
                    >
                      {att.signature_valid ? '✓ SIG VALID' : '✕ SIG INVALID'}
                    </span>
                  </div>
                  <span className="font-mono text-[10px] text-slate-400">
                    {new Date(att.created_at).toLocaleString()}
                  </span>
                </div>
                {att.note && <p className="mt-1 text-[11px] text-slate-600">{att.note}</p>}
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}
