import { useState } from 'react'
import { Globe } from 'lucide-react'
import { post } from '../api'
import { ErrorBox, SeverityBadge, StatusBadge } from './common'

export default function WebSecurity() {
  const [target, setTarget] = useState('127.0.0.1')
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function assess() {
    setBusy(true); setError(''); setResult(null)
    try { setResult(await post('/web/assess', { target })) }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy(false) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <div className="card space-y-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Globe className="h-4 w-4 text-sky-400" /> Évaluation de la sécurité web</h2>
        <p className="text-xs text-slate-400">
          Analyse non destructive des technologies et mauvaises configurations web (WhatWeb, Nikto) sur les endpoints déjà détectés
          de l'équipement autorisé. Aucune tentative d'exploitation.
        </p>
        <div className="flex flex-wrap gap-2">
          <input className="input max-w-[240px]" value={target} onChange={e => setTarget(e.target.value)} placeholder="IP autorisée" />
          <button className="btn" onClick={assess} disabled={busy}>{busy ? 'Analyse…' : "Évaluer l'exposition web"}</button>
        </div>
      </div>

      {result && (
        <div className="card space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Cible : <span className="font-mono text-sky-300">{result.ip}</span></span>
            <StatusBadge value={result.status === 'ok' ? 'ok' : result.status} />
            {result.endpoints && <span className="text-slate-500">endpoints : {result.endpoints.join(', ')}</span>}
          </div>
          {result.note && <p className="text-[11px] text-slate-500">{result.note}</p>}
          {(result.results || []).map((r: any, i: number) => (
            <div key={i} className="rounded-lg border border-slate-800 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">{r.tool} · <span className="font-mono text-sky-300">{r.endpoint}</span></span>
                <StatusBadge value={r.status === 'ok' ? 'ok' : r.status} />
              </div>
              {r.error && <div className="mt-1 text-red-300">{r.error}</div>}
              {r.output_excerpt && <pre className="mt-2 max-h-40 overflow-auto rounded bg-slate-950 p-2 text-[10px] text-slate-300">{r.output_excerpt}</pre>}
            </div>
          ))}
          {result.status === 'ok' && (
            <p className="flex items-center gap-2 text-[10px] text-slate-500">Les résultats des outils restent des observations à confirmer par un analyste. <SeverityBadge value="info" /></p>
          )}
        </div>
      )}
    </div>
  )
}
