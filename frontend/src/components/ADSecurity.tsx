import { useState } from 'react'
import { Users } from 'lucide-react'
import { post } from '../api'
import { Empty, ErrorBox, SeverityBadge } from './common'

const EXAMPLE = JSON.stringify([
  { username: "adm_backup", enabled: true, admin: true, password_never_expires: true, last_logon_days: 210 },
  { username: "svc_sql", enabled: true, spn: true, password_age_days: 400 },
  { username: "legacy_app", enabled: true, kerberos_preauth: false }
], null, 2)

export default function ADSecurity() {
  const [exportText, setExportText] = useState(EXAMPLE)
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function analyze() {
    setBusy(true); setError(''); setResult(null)
    try {
      let accounts: unknown
      try { accounts = JSON.parse(exportText) } catch { throw new Error('Export JSON invalide') }
      if (!Array.isArray(accounts)) throw new Error('L’export doit être une liste de comptes')
      const out = await post('/tasks', { agent: 'ActiveDirectorySecurityAgent', action: 'analyze_export', payload: { accounts } })
      if (out.status !== 'ok') throw new Error(out.error || 'échec de l’agent')
      setResult(out.data)
    } catch (e: any) { setError(e.message) }
    finally { setBusy(false) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <div className="card space-y-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Users className="h-4 w-4 text-sky-400" /> Sécurité Active Directory</h2>
        <p className="text-xs text-slate-400">
          Aucun outil AD (BloodHound, NetExec, Impacket) n'est supposé disponible. Collez un <b>export d'inventaire</b> de comptes
          (JSON) : l'agent analyse localement les risques réels (admins dormants, AS-REP roastables, SPN kerberoastables, mots de passe sans expiration…).
        </p>
        <textarea className="input font-mono text-[11px]" rows={10} value={exportText} onChange={e => setExportText(e.target.value)} spellCheck={false} />
        <div className="flex gap-2">
          <button className="btn" onClick={analyze} disabled={busy}>{busy ? 'Analyse…' : "Analyser l'export"}</button>
          <button className="btn-ghost" onClick={() => { setExportText(EXAMPLE); setResult(null) }}>Exemple</button>
        </div>
      </div>

      {result && (
        <div className="card space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">{result.accounts_analyzed} compte(s) analysé(s)</span>
            <span className="text-slate-500">{result.source}</span>
          </div>
          {(result.findings || []).map((f: any, i: number) => (
            <div key={i} className="rounded border border-slate-800 p-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-200">{f.title}</span>
                <span className="flex items-center gap-2"><SeverityBadge value={f.severity} /><span className="text-slate-400">{f.count}</span></span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">{f.accounts.join(', ')}</div>
              <div className="mt-1 text-[11px] text-amber-300">Recommandation : {f.recommendation}</div>
            </div>
          ))}
          {(result.findings || []).length === 0 && <Empty text="Aucun risque détecté dans cet export." />}
        </div>
      )}
    </div>
  )
}
