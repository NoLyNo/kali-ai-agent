import { useState } from 'react'
import { Flame } from 'lucide-react'
import { post } from '../api'
import { Empty, ErrorBox, SeverityBadge, StatusBadge } from './common'

export default function FirewallManager() {
  const [exposure, setExposure] = useState<any>(null)
  const [configAudit, setConfigAudit] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')

  async function run(key: string, action: string, setter: (v: any) => void) {
    setBusy(key); setError('')
    try {
      const out = await post('/tasks', { agent: 'FirewallSecurityAgent', action, payload: {} })
      if (out.status !== 'ok') throw new Error(out.error || 'échec de l\'agent')
      setter(out.data)
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <div className="card space-y-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Flame className="h-4 w-4 text-orange-400" /> Gestionnaire de pare-feu</h2>
        <p className="text-xs text-slate-400">Analyse de l'exposition observée (ports réels détectés) et audit des configurations de filtrage sauvegardées. Aucune règle n'est modifiée.</p>
        <div className="flex flex-wrap gap-2">
          <button className="btn" disabled={!!busy} onClick={() => run('exposure', 'analyze_exposure', setExposure)}>{busy === 'exposure' ? 'Analyse…' : "Analyser l'exposition"}</button>
          <button className="btn-ghost" disabled={!!busy} onClick={() => run('config', 'audit_saved_config', setConfigAudit)}>{busy === 'config' ? 'Audit…' : 'Auditer les configurations'}</button>
        </div>
      </div>

      {exposure && (
        <div className="card space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Services exposés :</span>
            {Object.entries(exposure.counts || {}).map(([sev, n]) => <span key={sev} className="flex items-center gap-1"><SeverityBadge value={sev} /><b className="text-slate-200">{String(n)}</b></span>)}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-2">IP</th><th>Port</th><th>Service</th><th>Gravité</th></tr></thead>
              <tbody>
                {(exposure.exposed_services || []).map((r: any, i: number) => (
                  <tr key={i} className="border-b border-slate-800/60">
                    <td className="py-1.5 font-mono text-sky-300">{r.ip}</td>
                    <td>{r.port}/{r.protocol}</td>
                    <td className="text-slate-400">{r.name || '—'}</td>
                    <td><SeverityBadge value={r.severity} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {(exposure.exposed_services || []).length === 0 && <Empty text="Aucun service exposé enregistré." />}
          </div>
          <p className="text-[11px] text-slate-500">{exposure.note} {exposure.recommendation}</p>
        </div>
      )}

      {configAudit && (
        <div className="card space-y-2">
          <h3 className="text-sm font-semibold">Audit des configurations sauvegardées</h3>
          {configAudit.status !== 'ok' ? (
            <p className="text-xs text-amber-300">{configAudit.reason}</p>
          ) : (
            (configAudit.results || []).map((r: any) => (
              <div key={r.backup_id} className="rounded border border-slate-800 p-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-slate-300">{r.vendor} · <span className="font-mono text-[10px] text-slate-500">{r.backup_id.slice(0, 8)}…</span></span>
                  <StatusBadge value={r.findings > 0 ? 'potential' : 'ok'} />
                </div>
                {r.items.map((item: any, i: number) => (
                  <div key={i} className="mt-1 flex items-start gap-2 text-[11px]">
                    <SeverityBadge value={item.severity} />
                    <span className="text-slate-400">{item.detail}</span>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  )
}
