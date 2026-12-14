import { useCallback, useEffect, useState } from 'react'
import { fetchAuditBundle, fetchAuditLogs } from '../api/client'
import type { AuditBundleResponse, AuditLogEntry } from '../types/provenance'

interface AuditLogModalProps {
  isOpen: boolean
  onClose: () => void
}

export function AuditLogModal({ isOpen, onClose }: AuditLogModalProps) {
  const [events, setEvents] = useState<AuditLogEntry[]>([])
  const [totalCount, setTotalCount] = useState(0)
  const [isLoading, setIsLoading] = useState(false)
  const [isDownloadingBundle, setIsDownloadingBundle] = useState(false)
  const [lastBundle, setLastBundle] = useState<AuditBundleResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const loadLogs = useCallback(async () => {
    setIsLoading(true)
    setErrorMessage(null)
    try {
      const resp = await fetchAuditLogs(50)
      setEvents(resp.events)
      setTotalCount(resp.total_count)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to fetch audit logs.')
    } finally {
      setIsLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!isOpen) return
    let cancelled = false
    async function init() {
      try {
        const resp = await fetchAuditLogs(50)
        if (!cancelled) {
          setEvents(resp.events)
          setTotalCount(resp.total_count)
          setErrorMessage(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMessage(err instanceof Error ? err.message : 'Failed to fetch audit logs.')
        }
      }
    }
    void init()
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => {
      cancelled = true
      window.removeEventListener('keydown', handleKeyDown)
    }
  }, [isOpen, onClose])

  if (!isOpen) {
    return null
  }

  async function handleDownloadBundle() {
    setIsDownloadingBundle(true)
    setErrorMessage(null)
    try {
      const bundle = await fetchAuditBundle()
      setLastBundle(bundle)
      const formatted = JSON.stringify(bundle, null, 2)
      const blob = new Blob([formatted], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `provenance-audit-bundle-${Date.now()}.json`
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      URL.revokeObjectURL(url)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to export audit bundle.')
    } finally {
      setIsDownloadingBundle(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="audit-modal-title"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-6 py-4">
          <div>
            <h3 id="audit-modal-title" className="text-base font-semibold text-slate-900">
              📜 Security Audit Log &amp; Signed Chain Bundle
            </h3>
            <p className="font-mono text-xs text-slate-500">
              GET /audit ({totalCount} recorded events) • GET /audit/bundle
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadLogs()}
              disabled={isLoading}
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              {isLoading ? 'Refreshing...' : 'Refresh Events'}
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadBundle()}
              disabled={isDownloadingBundle}
              className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-50"
            >
              {isDownloadingBundle ? 'Exporting...' : 'Download Audit Bundle'}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              Close
            </button>
          </div>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-6">
          {errorMessage && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700">
              {errorMessage}
            </div>
          )}

          {lastBundle && (
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-emerald-800">
                  ✅ Signed Audit Bundle Exported ({lastBundle.chain_length} blocks,{' '}
                  {lastBundle.creator_keys.length} creator keys)
                </span>
                <span className="font-mono text-[11px] text-slate-700">
                  is_valid: {String(lastBundle.is_valid)}
                </span>
              </div>
              <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-700">
                <div className="break-all">bundle_sha256: {lastBundle.bundle_sha256}</div>
                <div className="break-all text-emerald-800">
                  notary_bundle_signature: {lastBundle.notary_bundle_signature}
                </div>
              </div>
            </div>
          )}

          {events.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-8 text-center text-xs text-slate-500">
              No security or ledger events recorded yet.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 rounded-xl border border-slate-200 bg-white">
              {events.map((event) => {
                const isFailure =
                  event.outcome === 'failure' ||
                  event.outcome === 'unverified' ||
                  event.outcome === 'mismatch_or_tampered'
                return (
                  <div key={event.id} className="space-y-1 px-4 py-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-700">
                          {event.action}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            isFailure
                              ? 'border-rose-200 bg-rose-50 text-rose-700'
                              : 'border-emerald-200 bg-emerald-50 text-emerald-700'
                          }`}
                        >
                          {event.outcome}
                        </span>
                        <span className="font-medium text-slate-700">
                          {event.actor_email || 'anonymous'}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-500">
                        {new Date(event.timestamp).toLocaleString()}
                      </span>
                    </div>
                    {Object.keys(event.metadata).length > 0 && (
                      <div className="truncate font-mono text-[11px] text-slate-500">
                        {JSON.stringify(event.metadata)}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
