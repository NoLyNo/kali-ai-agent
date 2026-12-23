import { useCallback, useEffect, useState } from 'react'
import { CircleStop, GitBranch, Play, Send, ShieldCheck } from 'lucide-react'
import { api, post } from '../api'
import type { MissionDetail, MissionListItem, MissionRunnerStatus } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'

const MISSION_STATUS: Record<string, string> = {
  PENDING: 'unverified', PLANNING: 'potential', WAITING_APPROVAL: 'potential', READY: 'ok',
  RUNNING: 'potential', VALIDATING: 'potential', COMPLETED: 'ok', FAILED: 'failed', CANCELLED: 'unverified', PAUSED: 'denied',
}
const TASK_STATUS: Record<string, string> = {
  PENDING: 'unverified', READY: 'potential', RUNNING: 'potential', COMPLETED: 'ok', FAILED: 'failed', CANCELLED: 'unverified', SKIPPED: 'denied',
}

export default function Missions() {
  const [missions, setMissions] = useState<MissionListItem[]>([])
  const [runner, setRunner] = useState<MissionRunnerStatus | null>(null)
  const [selected, setSelected] = useState<MissionDetail | null>(null)
  const [objective, setObjective] = useState('')
  const [target, setTarget] = useState('127.0.0.1')
  const [planPreview, setPlanPreview] = useState<any>(null)
  const [dryRun, setDryRun] = useState<any>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')

  const load = useCallback(async () => {
    try {
      const [list, status] = await Promise.all([api<MissionListItem[]>('/missions'), api<MissionRunnerStatus>('/missions/runner-status')])
      setMissions(list); setRunner(status); setError('')
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => {
    load()
    const timer = window.setInterval(load, 4000)
    return () => window.clearInterval(timer)
  }, [load])

  // Keep the opened mission detail live (statuses change asynchronously while it runs).
  const selectedId = selected?.id
  useEffect(() => {
    if (!selectedId) return
    const timer = window.setInterval(async () => {
      try { setSelected(await api<MissionDetail>(`/missions/${selectedId}`)) } catch { /* transient */ }
    }, 4000)
    return () => window.clearInterval(timer)
  }, [selectedId])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { await fn(); setNotice(message); await load(); if (selected) await open(selected.id) }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy('create'); setError(''); setNotice('')
    try {
      const created = await post<MissionDetail>('/missions', { objective, target: target || undefined })
      setNotice(`Mission planifiée (${created.status}) · moteur ${created.engine}`)
      setObjective('')
      setSelected(created)
      await load()
    } catch (err: any) { setError(`${err.code || ''} ${err.message}`.trim()) }
    finally { setBusy('') }
  }

  async function open(id: string) {
    try { setSelected(await api<MissionDetail>(`/missions/${id}`)) }
    catch (e: any) { setError(e.message) }
  }

  async function decide(approve: boolean) {
    if (!selected?.approval_id) return
    await act('decide', () => post(`/approvals/${selected.approval_id}/decide`, {
      decision: approve ? 'approve' : 'reject',
      justification: approve ? 'Approbation administrateur' : 'Rejet administrateur',
    }), approve ? 'Mission approuvée.' : 'Mission rejetée.')
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      {runner?.running && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/40 bg-sky-950/40 px-4 py-3">
          <div className="flex items-center gap-2 text-sm text-sky-200">
            <span className="h-2 w-2 animate-pulse rounded-full bg-sky-400" />
            Mission en cours <span className="font-mono text-xs text-sky-300">{runner.mission_id}</span>
            {runner.stop_requested && <span className="text-amber-300">· arrêt demandé</span>}
          </div>
          <button
            className="flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-50"
            disabled={!!busy || runner.stop_requested}
            onClick={() => runner.mission_id && act('stop', () => post(`/missions/${runner.mission_id}/stop`, {}), 'Arrêt demandé (coopératif, fin de tâche en cours).')}
          >
            <CircleStop className="h-4 w-4" /> Arrêter
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <form onSubmit={submit} className="card space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Send className="h-4 w-4 text-sky-400" /> Nouvelle mission</h2>
          <p className="text-[11px] text-slate-400">La demande est analysée (intention, périmètre, risque), planifiée en tâches dépendantes, puis exécutée par le moteur approprié.</p>
          <textarea className="input" rows={3} required minLength={3} placeholder="Ex. audit réseau complet de 127.0.0.1" value={objective} onChange={e => setObjective(e.target.value)} />
          <div>
            <label className="mb-1 block text-xs text-slate-400">Cible (optionnelle selon l'objectif)</label>
            <input className="input" value={target} onChange={e => setTarget(e.target.value)} />
          </div>
          <button className="btn w-full" disabled={!!busy}>{busy === 'create' ? 'Analyse et planification…' : 'Soumettre la mission'}</button>
        </form>

        <div className="card space-y-2 xl:col-span-2">
          <h2 className="text-sm font-semibold">Missions ({missions.length})</h2>
          <div className="max-h-64 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-slate-800 bg-slate-900 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">Objectif</th><th>Statut</th><th>Moteur</th><th>Risque</th><th>Créée</th><th></th></tr>
              </thead>
              <tbody>
                {missions.map(m => (
                  <tr key={m.id} className={`border-b border-slate-800/60 ${selected?.id === m.id ? 'bg-sky-950/30' : ''}`}>
                    <td className="max-w-[260px] truncate py-1.5 text-slate-200" title={m.objective}>{m.objective}</td>
                    <td><StatusBadge value={MISSION_STATUS[m.status] || m.status} /><span className="ml-1 text-[9px] text-slate-500">{m.status}</span></td>
                    <td className="text-slate-400">{m.engine}</td>
                    <td><SeverityBadge value={m.risk_level === 'critical' ? 'critical' : m.risk_level === 'high' ? 'high' : m.risk_level === 'medium' ? 'medium' : 'low'} /></td>
                    <td className="text-[10px] text-slate-500">{fmtDate(m.created_at)}</td>
                    <td><button className="btn-ghost text-[10px]" onClick={() => open(m.id)}>Ouvrir</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {missions.length === 0 && <Empty text="Aucune mission. Soumettez la première." />}
          </div>
        </div>
      </div>

      {selected && (
        <div className="card space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold"><GitBranch className="h-4 w-4 text-sky-400" /> {selected.objective}</h2>
              <div className="text-[10px] text-slate-500">
                {selected.id} · moteur <span className="text-slate-300">{selected.engine}</span> ({selected.engine_reason}) · cible <span className="font-mono">{selected.scope || '—'}</span> · propriétaire {selected.owner}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge value={MISSION_STATUS[selected.status] || selected.status} />
              <span className="text-[10px] text-slate-400">{selected.status}</span>
              {selected.approval_id && selected.status === 'WAITING_APPROVAL' && (
                <>
                  <button className="btn-ghost flex items-center gap-1 text-[10px]" disabled={!!busy} onClick={() => decide(true)}><ShieldCheck className="h-3 w-3 text-emerald-400" /> Approuver</button>
                  <button className="btn-ghost text-[10px]" disabled={!!busy} onClick={() => decide(false)}>Rejeter</button>
                </>
              )}
              {(selected.status === 'READY' || selected.status === 'PAUSED') && (
                <button className="btn-ghost flex items-center gap-1 text-[10px]" disabled={!!busy || runner?.running} onClick={() => act('run', () => post(`/missions/${selected.id}/run`, {}), 'Mission démarrée.')}><Play className="h-3 w-3" /> Démarrer</button>
              )}
              <button className="btn-ghost text-[10px]" disabled={!!busy} onClick={async () => {
                setBusy('plan')
                try { setPlanPreview(await api(`/missions/${selected.id}/plan`)) }
                catch (e: any) { setError(e.message) } finally { setBusy('') }
              }}>Aperçu du plan</button>
              <button className="btn-ghost text-[10px]" disabled={!!busy} onClick={async () => {
                setBusy('dry')
                try { setDryRun(await post(`/missions/${selected.id}/dry-run`, {})) }
                catch (e: any) { setError(e.message) } finally { setBusy('') }
              }}>Dry Run</button>
              {!['COMPLETED', 'CANCELLED'].includes(selected.status) && (
                <button className="btn-ghost text-[10px] text-red-300" disabled={!!busy} onClick={() => act('cancel', () => post(`/missions/${selected.id}/cancel`, {}), 'Mission annulée.')}>Annuler</button>
              )}
            </div>
          </div>

          {selected.analysis && (
            <div className="flex flex-wrap gap-2 text-[10px] text-slate-400">
              <span>intention <b className="text-slate-200">{selected.analysis.intent}</b></span>
              <span>confiance {selected.analysis.confidence}</span>
              <span>risque <b className="text-slate-200">{selected.analysis.risk_level}</b></span>
              <span>{selected.analysis.scope_reason}</span>
              {selected.coordinators && <span>coordinateurs : {selected.coordinators.map(c => c.domain).join(', ')}</span>}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">#</th><th>Agent</th><th>Action</th><th>Dépend de</th><th>Statut</th><th>Tentatives</th><th>Erreur</th><th>Résultat</th></tr>
              </thead>
              <tbody>
                {selected.tasks.map((t, i) => (
                  <tr key={t.id} className="border-b border-slate-800/60 align-top">
                    <td className="py-1.5 text-slate-500">{i + 1}</td>
                    <td className="text-sky-300">{t.agent_id}</td>
                    <td className="font-mono text-[10px]">{t.task_type}</td>
                    <td className="text-[10px] text-slate-500">{t.depends_on.length === 0 ? '—' : t.depends_on.map(d => selected.tasks.findIndex(x => x.id === d) + 1).join(', ')}</td>
                    <td><StatusBadge value={TASK_STATUS[t.status] || t.status} /><span className="ml-1 text-[9px] text-slate-500">{t.status}</span></td>
                    <td className="text-slate-400">{t.attempts ?? 0}</td>
                    <td className="max-w-[200px] truncate text-red-300" title={t.error || ''}>{t.error || '—'}</td>
                    <td className="max-w-[260px]">
                      {t.result ? (
                        <details>
                          <summary className="cursor-pointer text-[10px] text-sky-400">voir</summary>
                          <pre className="mt-1 max-h-40 overflow-auto rounded bg-slate-950 p-2 text-[9px] text-slate-300">{JSON.stringify(t.result, null, 2)}</pre>
                        </details>
                      ) : <span className="text-slate-600">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected.last_checkpoint && (
            <div className="text-[10px] text-slate-500">
              Dernier checkpoint : {fmtDate(selected.last_checkpoint.at)} · état <span className="font-mono">{JSON.stringify(selected.last_checkpoint.state).slice(0, 160)}</span>
            </div>
          )}

          {planPreview && (
            <div className="rounded border border-slate-800 bg-slate-950/50 p-2 text-[10px]">
              <div className="mb-1 flex items-center justify-between">
                <span className="font-semibold text-slate-300">
                  Plan · {planPreview.execution_steps?.length} étape(s) · {planPreview.resource_estimate?.ram_mb} Mo RAM estimés · {planPreview.resource_estimate?.duration_seconds ?? 'n/a'} s
                </span>
                <button className="btn-ghost text-[9px]" onClick={() => setPlanPreview(null)}>Fermer</button>
              </div>
              <div className="text-slate-400">Risque global : {planPreview.risk_assessment?.overall} · statut du plan : {planPreview.status}</div>
              {planPreview.approval_requirements?.map((a: string, i: number) => <div key={i} className="text-amber-300">• {a}</div>)}
              {planPreview.execution_steps?.map((s: any, i: number) => (
                <div key={s.step_id} className="border-t border-slate-800/60 py-0.5">
                  {i + 1}. <span className="text-sky-300">{s.agent_id}</span> → {s.action} {s.tool_id ? `· ${s.tool_id}` : ''}{' '}
                  <span className="text-slate-500">risque {s.risk_level}{s.depends_on?.length ? ` · dépend de ${s.depends_on.length}` : ''}</span>
                </div>
              ))}
              <div className="mt-1 text-slate-600">Rollback : {String(planPreview.rollback_strategy || '').slice(0, 140)}…</div>
            </div>
          )}

          {dryRun && (
            <div className="rounded border border-sky-900/50 bg-sky-950/20 p-2 text-[10px]">
              <div className="mb-1 flex items-center justify-between">
                <span className="font-semibold text-sky-200">
                  Dry Run · statut {dryRun.status} (jamais EXECUTED) · {dryRun.would_execute ? 'serait exécuté' : 'ne s’exécuterait pas'}
                </span>
                <button className="btn-ghost text-[9px]" onClick={() => setDryRun(null)}>Fermer</button>
              </div>
              {dryRun.blocking?.map((b: string, i: number) => <div key={`b${i}`} className="text-red-300">✖ {b}</div>)}
              {dryRun.warnings?.map((w: string, i: number) => <div key={`w${i}`} className="text-amber-300">⚠ {w}</div>)}
              {dryRun.steps?.map((s: any) => (
                <div key={s.step_id} className="border-t border-slate-800/60 py-0.5 text-slate-400">
                  {s.agent_id} {s.tool_id ? `· ${s.tool_id}` : ''} : {s.checks.map((c: any) => `${c.check}=${c.ok ? 'ok' : 'KO'}`).join(' · ')}
                </div>
              ))}
              <div className="mt-1 text-slate-500">
                {dryRun.resources?.ram_available_mb} Mo RAM disponibles · verdict {dryRun.resource_forecast?.verdict} · {String(dryRun.note || '').slice(0, 120)}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
