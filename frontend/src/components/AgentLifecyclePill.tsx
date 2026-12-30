import { Play, Square } from 'lucide-react'
import { fmtDate } from './common'

export interface LifecycleView {
  state: string
  running: boolean
  last_started_at?: string | null
  last_error?: string
  started_by?: string | null
}

const STATES: Record<string, { label: string; dot: string; text: string }> = {
  RUNNING: { label: 'RUNNING', dot: 'bg-emerald-400', text: 'text-emerald-300' },
  STARTING: { label: 'STARTING…', dot: 'bg-amber-400 animate-pulse', text: 'text-amber-300' },
  STOPPING: { label: 'STOPPING…', dot: 'bg-amber-400 animate-pulse', text: 'text-amber-300' },
  STOPPED: { label: 'STOPPED', dot: 'bg-slate-500', text: 'text-slate-400' },
  FAILED: { label: 'FAILED', dot: 'bg-red-500', text: 'text-red-300' },
}

export default function AgentLifecyclePill({
  lifecycle,
  busy,
  detailed = false,
  onControl,
}: {
  lifecycle: LifecycleView | null
  busy: boolean
  detailed?: boolean
  onControl: (action: 'start' | 'stop') => void
}) {
  const state = STATES[lifecycle?.state || 'STOPPED'] || STATES.STOPPED
  const running = lifecycle?.state === 'RUNNING'
  const transitional = lifecycle?.state === 'STARTING' || lifecycle?.state === 'STOPPING'

  return (
    <div className={`flex flex-wrap items-center gap-2 ${detailed ? 'card' : ''}`}>
      <span className="flex items-center gap-1.5 rounded border border-slate-800 bg-slate-900/60 px-2 py-1 text-[10px] font-semibold" title={lifecycle?.last_error || ''}>
        <span className={`h-2 w-2 rounded-full ${state.dot}`} />
        <span className={state.text}>{state.label}</span>
      </span>
      <button className="btn-ghost flex items-center gap-1 text-[10px]" disabled={busy || running || transitional} onClick={() => onControl('start')}>
        <Play className="h-3 w-3" /> Démarrer
      </button>
      <button
        className="btn-ghost flex items-center gap-1 text-[10px] text-red-300"
        disabled={busy || !running || transitional}
        onClick={() => {
          if (window.confirm('Les tâches en cours seront interrompues et les sessions terminal fermées. Confirmer l’arrêt ?')) onControl('stop')
        }}
      >
        <Square className="h-3 w-3" /> Arrêter
      </button>
      {detailed && (
        <div className="w-full space-y-0.5 text-[10px] text-slate-500">
          <div>Dernier démarrage : {lifecycle?.last_started_at ? fmtDate(lifecycle.last_started_at) : 'jamais'} {lifecycle?.started_by ? `· par ${lifecycle.started_by}` : ''}</div>
          {lifecycle?.state === 'FAILED' && lifecycle.last_error && <div className="text-red-300">Cause du dernier échec : {lifecycle.last_error}</div>}
          <div>État persisté en base : il survit au rechargement du serveur.</div>
        </div>
      )}
    </div>
  )
}
