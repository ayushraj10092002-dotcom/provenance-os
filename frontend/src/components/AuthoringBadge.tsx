import type { AuthoringMode } from '../types/provenance'

const MODE_CONFIG: Record<AuthoringMode, { label: string; classes: string }> = {
  human: {
    label: 'Human Authored',
    classes: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  },
  ai_assisted: {
    label: 'AI Assisted',
    classes: 'border-indigo-200 bg-indigo-50 text-indigo-700',
  },
  unverified: {
    label: 'Unverified',
    classes: 'border-amber-200 bg-amber-50 text-amber-800',
  },
}

interface AuthoringBadgeProps {
  mode: AuthoringMode
}

export function AuthoringBadge({ mode }: AuthoringBadgeProps) {
  const config = MODE_CONFIG[mode] ?? {
    label: mode,
    classes: 'border-slate-200 bg-slate-100 text-slate-700',
  }

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-wide ${config.classes}`}
    >
      {config.label}
    </span>
  )
}
