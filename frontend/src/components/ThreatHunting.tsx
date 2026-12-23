import { useState } from 'react'
import { Search } from 'lucide-react'
import { api } from '../api'
import { Empty, ErrorBox, SeverityBadge, StatusBadge } from './common'

export default function ThreatHunting() {
  const [indicator, setIndicator] = useState('')
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function hunt(e?: React.FormEvent) {
    e?.preventDefault()
    if (indicator.trim().length < 2) return
    setBusy(true); setError(''); setResult(null)
    try { setResult(await api(`/soc/hunt?q=${encodeURIComponent(indicator.trim())}`)) }
    catch (err: any) { setError(`${err.code || ''} ${err.message}`.trim()) }
    finally { setBusy(false) }
  }

  const examples = ['203.0.113.9', 'sshd', 'ssh_failed_login', 'CVE-', 'force brute']

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <form onSubmit={hunt} className="card space-y-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Search className="h-4 w-4 text-sky-400" /> Chasse aux menaces</h2>
        <p className="text-xs text-slate-400">Recherche d'un indicateur (IP, utilisateur, type d'événement, CVE, mot-clé) dans les événements normalisés, alertes, findings et incidents réellement enregistrés.</p>
        <div className="flex flex-wrap gap-2">
          <input className="input max-w-[320px]" value={indicator} onChange={e => setIndicator(e.target.value)} placeholder="Indicateur à chasser…" />
          <button className="btn" disabled={busy || indicator.trim().length < 2}>{busy ? 'Recherche…' : 'Chercher'}</button>
        </div>
        <div className="flex flex-wrap gap-1.5 text-[10px] text-slate-500">
          Exemples :
          {examples.map(ex => <button type="button" key={ex} className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300 hover:bg-slate-700" onClick={() => setIndicator(ex)}>{ex}</button>)}
        </div>
      </form>

      {result && (
        <div className="space-y-4">
          <div className="card flex flex-wrap gap-3 text-xs">
            <span className="text-slate-400">Indicateur <span className="font-mono text-sky-300">{result.indicator}</span></span>
            <span className="text-slate-400">Événements : <b className="text-slate-200">{result.counts.events}</b></span>
            <span className="text-slate-400">Alertes : <b className="text-slate-200">{result.counts.alerts}</b></span>
            <span className="text-slate-400">Findings : <b className="text-slate-200">{result.counts.findings}</b></span>
            <span className="text-slate-400">Incidents : <b className="text-slate-200">{result.counts.incidents}</b></span>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Événements</h3>
              {result.events.length === 0 ? <Empty text="Aucun événement." /> : result.events.map((e: any) => (
                <div key={e.id} className="border-b border-slate-800/60 py-1.5 text-[11px]">
                  <span className="text-sky-300">{e.event_type}</span> · <span className="font-mono text-slate-400">{e.source_ip || '—'}</span> · {e.username || '—'}
                  <div className="truncate text-slate-500" title={e.message}>{e.message}</div>
                </div>
              ))}
            </div>
            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Alertes</h3>
              {result.alerts.length === 0 ? <Empty text="Aucune alerte." /> : result.alerts.map((a: any) => (
                <div key={a.id} className="flex items-center justify-between gap-2 border-b border-slate-800/60 py-1.5 text-[11px]">
                  <span className="truncate text-slate-300" title={a.title}>{a.rule_id} · {a.title}</span>
                  <span className="flex shrink-0 gap-1"><SeverityBadge value={a.severity} /><StatusBadge value={a.status === 'open' ? 'failed' : 'ok'} /></span>
                </div>
              ))}
            </div>
            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Findings</h3>
              {result.findings.length === 0 ? <Empty text="Aucun finding." /> : result.findings.map((f: any) => (
                <div key={f.id} className="flex items-center justify-between gap-2 border-b border-slate-800/60 py-1.5 text-[11px]">
                  <span className="truncate text-slate-300" title={f.title}>{f.cve_id || ''} {f.title}</span>
                  <span className="flex shrink-0 gap-1"><SeverityBadge value={f.severity} /><span className="text-slate-500">{f.status}</span></span>
                </div>
              ))}
            </div>
            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Incidents</h3>
              {result.incidents.length === 0 ? <Empty text="Aucun incident." /> : result.incidents.map((i: any) => (
                <div key={i.id} className="flex items-center justify-between gap-2 border-b border-slate-800/60 py-1.5 text-[11px]">
                  <span className="truncate text-slate-300" title={i.title}>{i.title}</span>
                  <span className="flex shrink-0 gap-1"><SeverityBadge value={i.severity} /><StatusBadge value={i.status === 'resolved' || i.status === 'closed' ? 'ok' : 'potential'} /></span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
