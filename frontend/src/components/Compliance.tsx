import { useState } from 'react'
import { ClipboardCheck } from 'lucide-react'
import { post } from '../api'
import { ErrorBox, SeverityBadge, StatusBadge } from './common'

const STATUS_MAP: Record<string, string> = { pass: 'ok', warn: 'potential', fail: 'failed' }

export default function Compliance() {
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function evaluate() {
    setBusy(true); setError(''); setResult(null)
    try {
      const out = await post('/tasks', { agent: 'ComplianceAgent', action: 'evaluate', payload: {} })
      if (out.status !== 'ok') throw new Error(out.error || 'échec de l’agent')
      setResult(out.data)
    } catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <div className="card flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold"><ClipboardCheck className="h-4 w-4 text-emerald-400" /> Centre de conformité</h2>
          <p className="mt-1 text-xs text-slate-400">Auto-évaluation technique sur preuves vérifiables. Ce n'est pas une certification.</p>
        </div>
        <button className="btn" onClick={evaluate} disabled={busy}>{busy ? 'Évaluation…' : 'Évaluer les contrôles'}</button>
      </div>

      {result && (
        <div className="space-y-3">
          <div className="card flex flex-wrap items-center gap-4 text-xs">
            <span className="text-slate-400">Score : <b className="text-xl text-sky-300">{result.score_pct}%</b></span>
            <StatusBadge value={result.overall === 'conforme' ? 'ok' : result.overall === 'partiel' ? 'potential' : 'failed'} />
            <span className="text-slate-400">{result.overall} · {result.passed}/{result.total} contrôles</span>
            <span className="text-slate-500">gravité plateforme : <SeverityBadge value={result.platform_severity} /></span>
          </div>
          <div className="card overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">Contrôle</th><th>Statut</th><th>Preuve</th><th>Référence</th></tr>
              </thead>
              <tbody>
                {(result.controls || []).map((c: any, i: number) => (
                  <tr key={i} className="border-b border-slate-800/60">
                    <td className="py-2 text-slate-200">{c.control}</td>
                    <td><StatusBadge value={STATUS_MAP[c.status] || c.status} /></td>
                    <td className="max-w-md text-slate-400">{c.evidence}</td>
                    <td className="text-slate-500">{c.reference}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-[10px] text-slate-500">{result.note}</p>
        </div>
      )}
    </div>
  )
}
