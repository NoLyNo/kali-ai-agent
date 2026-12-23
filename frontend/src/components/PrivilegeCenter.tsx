import { useCallback, useEffect, useState } from 'react'
import { KeySquare, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api, post } from '../api'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

interface Method { method: string; available: boolean; reason: string; web_can_authenticate: boolean }
interface SessionRow { id: string; method: string; scope: string; expires_at: string; granted_by: string; revoked?: boolean }

export default function PrivilegeCenter() {
  const [status, setStatus] = useState<any>(null)
  const [history, setHistory] = useState<any>(null)
  const [tools, setTools] = useState<string[]>([])
  const [operation, setOperation] = useState('capture')
  const [toolId, setToolId] = useState('')
  const [target, setTarget] = useState('127.0.0.1')
  const [justification, setJustification] = useState('')
  const [decision, setDecision] = useState<any>(null)
  const [sudoers, setSudoers] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')

  const load = useCallback(async () => {
    try {
      const [s, h] = await Promise.all([api('/privileges/status'), api('/privileges/history?limit=20')])
      setStatus(s)
      setHistory(h)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])

  useEffect(() => {
    load()
    api('/kali-tools').then(d => setTools(d.tools.map((t: any) => t.tool_id))).catch(() => {})
  }, [load])

  async function requestPrivilege(e: React.FormEvent) {
    e.preventDefault()
    setBusy('request'); setError(''); setDecision(null)
    try {
      setDecision(await post('/privileges/request', {
        operation,
        tool_id: toolId || undefined,
        target: target || undefined,
        justification,
      }))
      await load()
    } catch (err: any) { setError(`${err.code || ''} ${err.message}`.trim()) }
    finally { setBusy('') }
  }

  async function revoke(sessionId: string) {
    setBusy(`revoke-${sessionId}`); setError('')
    try { await post(`/privileges/revoke/${sessionId}`, {}); await load() }
    catch (err: any) { setError(err.message) }
    finally { setBusy('') }
  }

  async function loadSudoers() {
    setBusy('sudoers')
    try { setSudoers(await api('/privileges/sudoers-recommendation')) }
    catch (e: any) { setError(e.message) }
    finally { setBusy('') }
  }

  return (
    <div className="space-y-5">
      <ErrorBox error={error} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="card space-y-2 xl:col-span-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><KeySquare className="h-4 w-4 text-sky-400" /> Authentification privilégiée</h2>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {(status?.methods || []).map((m: Method) => (
              <div key={m.method} className="rounded border border-slate-800 px-2 py-1.5 text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-200">{m.method}</span>
                  <StatusBadge value={m.available ? 'ok' : 'failed'} />
                </div>
                <div className="mt-0.5 text-slate-500">{m.reason}</div>
                <div className="text-[9px] text-slate-600">auth via le web : {m.web_can_authenticate ? 'oui' : 'jamais'}</div>
              </div>
            ))}
          </div>
          <p className="text-[10px] text-slate-500">{status?.note}</p>
        </div>

        <div className="card space-y-1 text-xs">
          <h3 className="text-sm font-semibold">Sessions actives ({status?.active_sessions?.length ?? 0})</h3>
          {(status?.active_sessions || []).map((s: SessionRow) => (
            <div key={s.id} className="flex items-center justify-between rounded border border-slate-800 px-2 py-1 text-[10px]">
              <span className="text-slate-300">{s.method} · {s.scope || 'général'}</span>
              <span className="text-slate-500">expire {fmtDate(s.expires_at)}</span>
              <button className="text-red-300 hover:underline" onClick={() => revoke(s.id)} disabled={busy === `revoke-${s.id}`}>Révoquer</button>
            </div>
          ))}
          {(status?.active_sessions || []).length === 0 && <div className="text-[10px] text-slate-500">Aucune session privilégiée active (métadonnées uniquement, jamais de secret).</div>}
          <div className="pt-1 text-[10px] text-slate-500">Requêtes en attente d'authentification locale : <b className="text-slate-300">{status?.pending_requests ?? 0}</b></div>
        </div>
      </div>

      <form onSubmit={requestPrivilege} className="card space-y-2">
        <h3 className="text-sm font-semibold">Demander une décision de privilège</h3>
        <p className="text-[11px] text-slate-400">Évalue l'opération (A/B/C/D) et indique si un privilège est nécessaire. N'authentifie jamais et n'accorde jamais de session.</p>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
          <input className="input text-xs" placeholder="opération (capture, restore_config…)" value={operation} onChange={e => setOperation(e.target.value)} required />
          <select className="input text-xs" value={toolId} onChange={e => setToolId(e.target.value)}>
            <option value="">aucun outil</option>
            {tools.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
          <input className="input text-xs" placeholder="cible (optionnel)" value={target} onChange={e => setTarget(e.target.value)} />
          <input className="input text-xs" placeholder="justification" value={justification} onChange={e => setJustification(e.target.value)} required minLength={3} />
        </div>
        <button className="btn" disabled={busy === 'request'}>Évaluer la demande</button>
        {decision && (
          <div className="space-y-1 rounded border border-slate-800 bg-slate-950/50 p-2 text-[11px]">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400">catégorie <b className="text-slate-200">{decision.authorization?.category}</b></span>
              <StatusBadge value={decision.status === 'no_privilege_needed' ? 'ok' : decision.status === 'awaiting_local_auth' ? 'potential' : 'failed'} />
              <span className="text-slate-300">{decision.status}</span>
              <span className="text-slate-500">méthode : {decision.method}</span>
            </div>
            <div className="text-slate-400">{decision.reason}</div>
            <div className="text-[10px] text-amber-300">{decision.next_step}</div>
            <div className="text-[10px] text-slate-500">{decision.authorization?.note}</div>
          </div>
        )}
      </form>

      {history && (
        <div className="card overflow-x-auto">
          <h3 className="mb-2 text-sm font-semibold">Historique (métadonnées)</h3>
          <table className="w-full text-left text-[11px]">
            <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-1.5">Date</th><th>Utilisateur</th><th>Opération</th><th>Catégorie</th><th>Méthode</th><th>Statut</th><th>Raison</th></tr></thead>
            <tbody>
              {(history.requests || []).map((r: any) => (
                <tr key={r.id} className="border-b border-slate-800/60">
                  <td className="py-1 text-slate-500">{fmtDate(r.created_at)}</td>
                  <td className="text-slate-300">{r.username}</td>
                  <td className="text-slate-300">{r.operation}{r.tool_id ? ` · ${r.tool_id}` : ''}</td>
                  <td className="text-slate-400">{r.category}</td>
                  <td className="text-slate-400">{r.method}</td>
                  <td><StatusBadge value={r.status === 'no_privilege_needed' ? 'ok' : r.status === 'denied' ? 'failed' : 'potential'} /></td>
                  <td className="max-w-[280px] truncate text-slate-500" title={r.reason}>{r.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {(history.requests || []).length === 0 && <Empty text="Aucune demande enregistrée." />}
          <p className="mt-1 text-[10px] text-slate-500">{history.note}</p>
        </div>
      )}

      <div className="card space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold"><ShieldAlert className="h-4 w-4 text-amber-400" /> Recommandation sudoers (jamais appliquée)</h3>
          <button className="btn-ghost text-[11px]" onClick={loadSudoers} disabled={busy === 'sudoers'}>Afficher</button>
        </div>
        {sudoers && (
          <div className="space-y-1 text-[11px]">
            <div className="flex items-center gap-2 text-slate-300"><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> appliqué : <b className="text-red-300">{sudoers.applied ? 'oui' : 'non'}</b></div>
            <div className="text-slate-400">{sudoers.principle}</div>
            <pre className="rounded bg-slate-950 p-2 text-[10px] text-slate-300">{sudoers.example_sudoers}</pre>
            <div className="text-[10px] text-red-300">Interdits : {sudoers.forbidden_examples.join(' · ')}</div>
            <p className="text-[10px] text-slate-500">{sudoers.explanation}</p>
          </div>
        )}
      </div>
    </div>
  )
}
