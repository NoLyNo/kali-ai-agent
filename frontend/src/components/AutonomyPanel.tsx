import { useCallback, useEffect, useState } from 'react'
import { CircleStop, Play, Repeat1, ShieldCheck } from 'lucide-react'
import { api, post } from '../api'
import type { AutonomyCycle, AutonomyStatus, AutonomyStep } from '../types'
import { ErrorBox, StatusBadge, fmtDate } from './common'

function isSteps(value: AutonomyStep | AutonomyStep[]): value is AutonomyStep[] {
  return Array.isArray(value)
}

function stepStatus(step: AutonomyStep | AutonomyStep[]): string {
  if (isSteps(step)) return step.length === 0 ? 'aucun hôte' : step.every(s => s.status === 'ok') ? 'ok' : 'partiel'
  return step.status
}

function CycleSummary({ cycle }: { cycle: AutonomyCycle }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-slate-200">Cycle {cycle.index}</span>
        <div className="flex items-center gap-2 text-[10px] text-slate-500">
          <span>{fmtDate(cycle.started_at)}</span>
          <StatusBadge value={cycle.status === 'completed' ? 'ok' : cycle.status} />
        </div>
      </div>
      {cycle.error && <div className="mt-1 text-red-300">{cycle.error}</div>}
      <div className="mt-2 flex flex-wrap gap-1.5">
        {Object.entries(cycle.steps).map(([key, step]) => (
          <span
            key={key}
            className={`rounded px-1.5 py-0.5 text-[10px] ${
              stepStatus(step) === 'ok' ? 'bg-emerald-600/20 text-emerald-300' : 'bg-amber-600/20 text-amber-300'
            }`}
            title={isSteps(step) ? step.map(s => `${s.target}: ${s.status}${s.error ? ` (${s.error})` : ''}`).join('\n') : step.error || ''}
          >
            {key} : {stepStatus(step)}
          </span>
        ))}
      </div>
    </div>
  )
}

export default function AutonomyPanel() {
  const [status, setStatus] = useState<AutonomyStatus | null>(null)
  const [target, setTarget] = useState('127.0.0.1')
  const [intervalS, setIntervalS] = useState('30')
  const [cycles, setCycles] = useState('1')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try { setStatus(await api<AutonomyStatus>('/autonomy/status')) }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => {
    load()
    const timer = window.setInterval(load, 3000)
    return () => window.clearInterval(timer)
  }, [load])

  async function start() {
    setBusy(true); setError('')
    try { setStatus(await post<AutonomyStatus>('/autonomy/start', { target, interval_seconds: Number(intervalS), max_cycles: Number(cycles) })) }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy(false) }
  }

  async function stop() {
    setBusy(true); setError('')
    try { const out = await post<{ status: AutonomyStatus }>('/autonomy/stop', {}); setStatus(out.status) }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy(false) }
  }

  const running = Boolean(status?.running)

  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Repeat1 className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold">Boucle autonome contrôlée</h2>
          <span className={`flex items-center gap-1.5 rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${running ? 'bg-emerald-600/20 text-emerald-300' : 'bg-slate-700/40 text-slate-400'}`}>
            <span className={`h-1.5 w-1.5 rounded-full ${running ? 'animate-pulse bg-emerald-400' : 'bg-slate-500'}`} />
            {running ? 'en cours' : status?.stop_requested ? 'arrêtée (sur demande)' : 'arrêtée'}
          </span>
        </div>
        {status?.cycles_done ? <span className="text-[10px] text-slate-500">{status.cycles_done}/{status.max_cycles} cycle(s)</span> : null}
      </div>
      <p className="text-xs text-slate-400">
        Enchaîne en boucle, dans le périmètre autorisé : découverte → scan des hôtes connus → corrélation CVE (avec apprentissage des décisions analyste) → détection.
        Chaque étape est tracée comme tâche d'agent ; l'arrêt est vérifié entre chaque étape et pendant l'attente.
      </p>
      <ErrorBox error={error} />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="md:col-span-2">
          <label className="mb-1 block text-xs text-slate-400">Cible autorisée (IP ou CIDR)</label>
          <input className="input" value={target} onChange={e => setTarget(e.target.value)} disabled={running} />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-400">Intervalle (s, min 10)</label>
          <input className="input" type="number" min={10} max={3600} value={intervalS} onChange={e => setIntervalS(e.target.value)} disabled={running} />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-400">Cycles max (1-20)</label>
          <input className="input" type="number" min={1} max={20} value={cycles} onChange={e => setCycles(e.target.value)} disabled={running} />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button className="btn flex items-center gap-2" onClick={start} disabled={busy || running}>
          <Play className="h-3.5 w-3.5" /> Démarrer l'agent
        </button>
        <button
          className="flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-red-500 disabled:opacity-50"
          onClick={stop}
          disabled={busy || !running}
        >
          <CircleStop className="h-3.5 w-3.5" /> Arrêter l'agent
        </button>
        {status?.target && (
          <span className="flex items-center gap-1 text-[11px] text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> cible {status.target} · démarré {fmtDate(status.started_at)}
          </span>
        )}
      </div>

      {status?.last_cycle && <CycleSummary cycle={status.last_cycle} />}
      {status && status.cycles.length > 1 && (
        <details className="text-xs text-slate-400">
          <summary className="cursor-pointer select-none">Historique des cycles ({status.cycles.length})</summary>
          <div className="mt-2 space-y-2">
            {[...status.cycles].reverse().slice(1, 6).map(c => <CycleSummary key={`${c.index}-${c.started_at}`} cycle={c} />)}
          </div>
        </details>
      )}
    </div>
  )
}
