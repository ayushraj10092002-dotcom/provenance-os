import { useState } from 'react'

interface CopyButtonProps {
  value: string
  label?: string
  copiedLabel?: string
  title?: string
  className?: string
}

export function CopyButton({
  value,
  label = 'Copy',
  copiedLabel = 'Copied',
  title = 'Copy to clipboard',
  className = '',
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    if (!value) return
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      // Ignore clipboard failures in restricted browser contexts.
    }
  }

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation()
        void handleCopy()
      }}
      title={title}
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium transition duration-150 active:scale-[0.97] ${
        copied
          ? 'border-emerald-300 bg-emerald-50 text-emerald-700'
          : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900'
      } ${className}`}
    >
      <span>{copied ? '✓' : '⧉'}</span>
      <span>{copied ? copiedLabel : label}</span>
    </button>
  )
}
