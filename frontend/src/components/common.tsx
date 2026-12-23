export function SeverityBadge({ value }: { value: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-600/30 text-red-300 border border-red-500/40',
    high: 'bg-orange-600/30 text-orange-300 border border-orange-500/40',
    medium: 'bg-amber-600/30 text-amber-300 border border-amber-500/40',
    low: 'bg-sky-600/30 text-sky-300 border border-sky-500/40',
    info: 'bg-slate-600/40 text-slate-300 border border-slate-500/40',
  }
  return <span className={`badge ${colors[value] || colors.info}`}>{value}</span>
}

export function StatusBadge({ value }: { value: string }) {
  const colors: Record<string, string> = {
    ok: 'bg-emerald-600/25 text-emerald-300',
    confirmed: 'bg-red-600/25 text-red-300',
    potential: 'bg-amber-600/25 text-amber-300',
    unverified: 'bg-slate-600/40 text-slate-300',
    false_positive: 'bg-slate-700/40 text-slate-400',
    up: 'bg-emerald-600/25 text-emerald-300',
    down: 'bg-red-600/25 text-red-300',
    failed: 'bg-red-600/25 text-red-300',
    denied: 'bg-amber-600/25 text-amber-300',
  }
  return <span className={`badge ${colors[value] || 'bg-slate-700/40 text-slate-300'}`}>{value}</span>
}

export function ErrorBox({ error }: { error: string }) {
  if (!error) return null
  return <div className="mb-4 rounded-lg border border-red-500/40 bg-red-950/50 px-4 py-3 text-sm text-red-200">{error}</div>
}

export function Empty({ text }: { text: string }) {
  return <div className="py-8 text-center text-sm text-slate-500">{text}</div>
}

export function fmtDate(value: string | null | undefined): string {
  if (!value) return '—'
  try { return new Date(value).toLocaleString('fr-FR') } catch { return value }
}
