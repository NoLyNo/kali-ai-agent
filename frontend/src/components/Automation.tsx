import { useCallback, useEffect, useState } from 'react'
import { Clock, FlaskConical, Play, Plus, Trash2 } from 'lucide-react'
import { api, patch, post } from '../api'
import type { AutomationAction, ScheduledJobOut, SchedulerStatus } from '../types'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

export default function Automation() {
  const [jobs, setJobs] = useState<ScheduledJobOut[]>([])
  const [actions, setActions] = useState<AutomationAction[]>([])
  const [scheduler, setScheduler] = useState<SchedulerStatus | null>(null)
  const [dryRunResult, setDryRunResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')

  const [name, setName] = useState('')
  const [actionType, setActionType] = useState('discovery')
  const [target, setTarget] = useState('127.0.0.1')
  const [interval, setIntervalMinutes] = useState('60')
  const [maxRuns, setMaxRuns] = useState('')
  const [priority, setPriority] = useState('NORMAL')
  const [mode, setMode] = useState('recurring')
  const [dependsOn, setDependsOn] = useState<string[]>([])

  const load = useCallback(async () => {
    try {
      const [j, s, a] = await Promise.all([
        api<ScheduledJobOut[]>('/automation/jobs'),
        api<SchedulerStatus>('/automation/status'),
        api<{ actions: AutomationAction[] }>('/automation/actions'),
      ])
      setJobs(j); setScheduler(s); setActions(a.actions)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => {
    load()
    const timer = window.setInterval(load, 5000)
    return () => window.clearInterval(timer)
  }, [load])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { const res = await fn(); setNotice(message); await load(); return res }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function create(e: React.FormEvent) {
    e.preventDefault()
    const spec = actions.find(a => a.key === actionType)
    await act('create', () => post('/automation/jobs', {
      name,
      action_type: actionType,
      target: spec?.requires_target ? target : undefined,
      interval_minutes: Number(interval),
      max_runs: maxRuns ? Number(maxRuns) : undefined,
      priority,
      mode,
      depends_on: dependsOn,
    }), 'Tâche planifiée créée.')
    setName('')
    setDependsOn([])
  }

  const currentSpec = actions.find(a => a.key === actionType)

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      <div className="card flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Clock className="h-4 w-4 text-sky-400" /> Planificateur en processus</h2>
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <StatusBadge value={scheduler?.running ? 'ok' : 'failed'} />
          <span>{scheduler?.running ? 'actif' : 'arrêté'} · tick {scheduler?.tick_seconds}s</span>
          {scheduler?.last_tick && <span>dernier tick {fmtDate(scheduler.last_tick)}</span>}
          <span>{scheduler?.jobs_executed_last_tick ?? 0} job(s) au dernier tick</span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <form onSubmit={create} className="card space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Plus className="h-4 w-4 text-sky-400" /> Nouvelle tâche planifiée</h2>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Nom</label>
            <input className="input" required minLength={3} value={name} onChange={e => setName(e.target.value)} placeholder="Découverte quotidienne" />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Action</label>
            <select className="input" value={actionType} onChange={e => setActionType(e.target.value)}>
              {actions.map(a => <option key={a.key} value={a.key}>{a.label}{a.active ? ' (active)' : ''}</option>)}
            </select>
          </div>
          {currentSpec?.requires_target && (
            <div>
              <label className="mb-1 block text-xs text-slate-400">Cible autorisée</label>
              <input className="input" value={target} onChange={e => setTarget(e.target.value)} />
            </div>
          )}
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Intervalle (min)</label>
              <input className="input" type="number" min={5} max={1440} value={interval} onChange={e => setIntervalMinutes(e.target.value)} />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Exécutions max</label>
              <input className="input" type="number" min={1} placeholder="illimité" value={maxRuns} onChange={e => setMaxRuns(e.target.value)} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Priorité</label>
              <select className="input" value={priority} onChange={e => setPriority(e.target.value)}>
                {['LOW', 'NORMAL', 'HIGH', 'CRITICAL'].map(p => <option key={p} value={p}>{p}</option>)}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Mode</label>
              <select className="input" value={mode} onChange={e => setMode(e.target.value)}>
                {['recurring', 'now', 'scheduled', 'later', 'event'].map(m => <option key={m} value={m}>{m}</option>)}
              </select>
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Dépend de ({dependsOn.length})</label>
            <select className="input" multiple size={3} value={dependsOn} onChange={e => setDependsOn(Array.from(e.target.selectedOptions).map(o => o.value))}>
              {jobs.map(j => <option key={j.id} value={j.id}>{j.name}</option>)}
            </select>
          </div>
          <button className="btn w-full" disabled={!!busy}>Créer la tâche</button>
          <p className="text-[10px] text-slate-500">Seules les actions non destructives sont planifiables. Toute remédiation reste soumise à approbation humaine.</p>
        </form>

        <div className="card space-y-2 xl:col-span-2">
          <h2 className="text-sm font-semibold">Tâches planifiées ({jobs.length})</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">Nom</th><th>Action</th><th>Cible</th><th>Intervalle</th><th>Prochaine</th><th>Exéc.</th><th>Dernier</th><th>Active</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {jobs.map(job => (
                  <tr key={job.id} className="border-b border-slate-800/60">
                    <td className="py-2 text-slate-200">{job.name}</td>
                    <td className="font-mono text-[10px] text-sky-300">{job.action_type}</td>
                    <td className="font-mono text-slate-400">{job.target || '—'}</td>
                    <td className="text-slate-400">{job.interval_minutes} min</td>
                    <td className="text-slate-400">{job.next_run_at ? fmtDate(job.next_run_at) : '—'}</td>
                    <td className="text-slate-400">{job.runs_count}{job.max_runs ? `/${job.max_runs}` : ''}</td>
                    <td>{job.last_status ? <StatusBadge value={job.last_status} /> : <span className="text-slate-600">jamais</span>}</td>
                    <td>
                      <button
                        onClick={() => act(`toggle-${job.id}`, () => patch(`/automation/jobs/${job.id}`, { enabled: !job.enabled }), job.enabled ? 'Tâche désactivée.' : 'Tâche réactivée.')}
                        disabled={!!busy}
                        className={`relative h-5 w-9 rounded-full transition ${job.enabled ? 'bg-emerald-600' : 'bg-slate-700'}`}
                      >
                        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all ${job.enabled ? 'left-[18px]' : 'left-0.5'}`} />
                      </button>
                    </td>
                    <td>
                      <div className="flex gap-1">
                        <button className="btn-ghost text-[10px]" title="Exécuter maintenant" onClick={() => act(`run-${job.id}`, () => post(`/automation/jobs/${job.id}/run`, {}), 'Tâche exécutée.')} disabled={!!busy}><Play className="h-3 w-3" /></button>
                        {job.enabled && !(job as any).paused && (
                          <button className="btn-ghost text-[10px]" title="Mettre en pause" onClick={() => act(`pause-${job.id}`, () => post(`/automation/jobs/${job.id}/pause`, {}), 'Tâche mise en pause.')} disabled={!!busy}>⏸</button>
                        )}
                        {(job as any).paused && (
                          <button className="btn-ghost text-[10px]" title="Reprendre" onClick={() => act(`resume-${job.id}`, () => post(`/automation/jobs/${job.id}/resume`, {}), 'Tâche reprise.')} disabled={!!busy}>▶</button>
                        )}
                        {job.enabled && (
                          <button className="btn-ghost text-[10px] text-amber-300" title="Annuler la tâche" onClick={() => act(`cancel-${job.id}`, () => post(`/automation/jobs/${job.id}/cancel`, {}), 'Tâche annulée.')} disabled={!!busy}>✖</button>
                        )}
                        <button className="btn-ghost text-[10px]" title="Simulation (dry-run)" onClick={() => act(`dry-${job.id}`, async () => setDryRunResult(await post(`/automation/jobs/${job.id}/dry-run`, {})), 'Simulation terminée.')} disabled={!!busy}><FlaskConical className="h-3 w-3" /></button>
                        <button className="btn-ghost text-[10px] text-red-300" title="Supprimer" onClick={() => act(`del-${job.id}`, () => api(`/automation/jobs/${job.id}`, { method: 'DELETE' }), 'Tâche supprimée.')} disabled={!!busy}><Trash2 className="h-3 w-3" /></button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {jobs.length === 0 && <Empty text="Aucune tâche planifiée." />}
          </div>
          {dryRunResult && (
            <div className="rounded border border-slate-800 bg-slate-950/60 p-2 text-[11px]">
              <div className="mb-1 font-semibold text-slate-300">Dry run · {dryRunResult.action_type} {dryRunResult.target || ''} → <span className={dryRunResult.would_execute ? 'text-emerald-300' : 'text-red-300'}>{dryRunResult.would_execute ? 'serait exécuté' : 'ne s’exécuterait pas'}</span></div>
              {dryRunResult.checks?.map((c: any, i: number) => (
                <div key={i} className={c.ok ? 'text-emerald-300' : 'text-red-300'}>• {c.check} : {c.detail}</div>
              ))}
              <div className="mt-1 text-[10px] text-slate-500">{dryRunResult.note}</div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
