import { useCallback, useEffect, useState } from 'react'
import {
  Activity, AlertTriangle, Bot, CheckCircle2, FileText, Gauge, HeartPulse,
  Radar, RefreshCw, Server, ShieldAlert, Wifi,
} from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, patch } from '../api'
import type { EventMessage, Operations, Section } from '../types'
import { Empty, SeverityBadge, fmtDate } from './common'

// ────────────────────────── helpers ──────────────────────────

function pct(value: number | null | undefined): string {
  return value === null || value === undefined ? 'non mesurée' : `${value}%`
}

function shortTime(iso: string): string {
  try { return new Date(iso).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }) } catch { return iso }
}

function dayLabel(iso: string): string {
  const d = new Date(`${iso}T00:00:00`)
  return d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })
}

// ────────────────────────── health gauge ──────────────────────────

function HealthGauge({ health, kpis }: { health: Operations['health']; kpis: Operations['kpis'] }) {
  return (
    <div className="flex flex-col">
      <svg viewBox="0 0 200 112" className="mx-auto w-full max-w-[230px]">
        <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="#1e293b" strokeWidth="16" strokeLinecap="round" />
        <path
          d="M 20 100 A 80 80 0 0 1 180 100"
          fill="none"
          stroke={health.color}
          strokeWidth="16"
          strokeLinecap="round"
          pathLength={100}
          strokeDasharray={`${health.score} 100`}
        />
        <text x="100" y="82" textAnchor="middle" fill="#e2e8f0" fontSize="30" fontWeight="800">{health.score}</text>
        <text x="100" y="97" textAnchor="middle" fill="#64748b" fontSize="10">/100</text>
      </svg>
      <div className="text-center">
        <div className="text-sm font-bold" style={{ color: health.color }}>{health.level}</div>
        <div className="text-[10px] uppercase tracking-widest text-slate-500">Incident Health Score</div>
      </div>
      <div className="mt-4 space-y-2 border-t border-slate-800 pt-3 text-xs">
        <Row icon={<ShieldAlert className="h-3.5 w-3.5 text-sky-400" />} label="Cas actifs" value={String(health.active_cases)} />
        <Row icon={<AlertTriangle className="h-3.5 w-3.5 text-red-400" />} label="Cas critiques" value={String(health.critical_cases)} />
        <Row icon={<Server className="h-3.5 w-3.5 text-emerald-400" />} label="Sauvegardes OK" value={`${kpis.backups_ok}/${kpis.backups_total}`} />
        <Row icon={<HeartPulse className="h-3.5 w-3.5 text-amber-400" />} label="Statut" value={health.status} />
      </div>
      <p className="mt-3 text-[10px] leading-relaxed text-slate-500" title={health.formula}>Formule : {health.formula}</p>
    </div>
  )
}

function Row({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="flex items-center justify-between">
      <span className="flex items-center gap-2 text-slate-400">{icon}{label}</span>
      <span className="font-semibold text-slate-200">{value}</span>
    </div>
  )
}

// ────────────────────────── AI investigation ──────────────────────────

function AiInvestigation({ summary, onOpenAssistant }: { summary: Operations['ai_summary']; onOpenAssistant: () => void }) {
  return (
    <div className="card">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="flex items-center gap-2 text-sm font-semibold"><Bot className="h-4 w-4 text-sky-400" /> Enquête IA</h3>
        <span className="max-w-[150px] truncate rounded bg-slate-800 px-1.5 py-0.5 text-[9px] uppercase tracking-wider text-slate-400" title={summary.provider}>{summary.provider}</span>
      </div>
      <p className="text-xs leading-relaxed text-slate-300">{summary.text}</p>
      <div className="mt-3 space-y-1 border-t border-slate-800 pt-2">
        <div className="text-[10px] uppercase tracking-wider text-slate-500">Sources utilisées</div>
        {summary.sources.map(s => (
          <div key={s} className="flex items-start gap-1.5 text-[11px] text-slate-400"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-emerald-500" />{s}</div>
        ))}
      </div>
      <button className="btn-ghost mt-3 w-full" onClick={onOpenAssistant}>Ouvrir l'assistant IA</button>
    </div>
  )
}

// ────────────────────────── attribution ──────────────────────────

function Attribution({ items }: { items: Operations['attribution'] }) {
  return (
    <div className="card">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold"><Radar className="h-4 w-4 text-sky-400" /> Attribution des menaces</h3>
      {items.length === 0 ? (
        <p className="text-xs text-slate-500">Aucune source de finding active.</p>
      ) : (
        <div className="space-y-3">
          {items.map(item => (
            <div key={item.source}>
              <div className="mb-1 flex justify-between text-[11px]">
                <span className="truncate text-slate-300">{item.source}</span>
                <span className="text-slate-400">{item.count} · {item.pct}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div className="h-full rounded-full bg-gradient-to-r from-sky-500 to-cyan-300" style={{ width: `${Math.max(4, item.pct)}%` }} />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ────────────────────────── topology ──────────────────────────

function Topology({ topology, onOpenMap }: { topology: Operations['topology']; onOpenMap: () => void }) {
  const nodes = topology.nodes.slice(0, 12)
  const positions = new Map<string, { x: number; y: number }>()
  nodes.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, nodes.length) - Math.PI / 2
    positions.set(n.id, { x: 160 + 118 * Math.cos(angle), y: 132 + 88 * Math.sin(angle) })
  })
  const color = (n: Operations['topology']['nodes'][number]) => (n.critical ? '#f87171' : n.status === 'down' ? '#fb923c' : '#2dd4bf')

  return (
    <div className="card">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">Topologie réseau</h3>
        <div className="flex items-center gap-3 text-[10px] text-slate-400">
          <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-full bg-teal-400" /> Normal</span>
          <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-full bg-red-400" /> Hôte critique</span>
        </div>
      </div>
      {nodes.length === 0 ? (
        <div className="py-10 text-center text-xs text-slate-500">
          Aucun équipement découvert dans le périmètre autorisé.<br />
          <button className="btn-ghost mt-3" onClick={onOpenMap}>Ouvrir Scanner réseau</button>
        </div>
      ) : (
        <svg viewBox="0 0 320 264" className="h-64 w-full">
          {topology.edges.map((e, i) => {
            const a = positions.get(e.source); const b = positions.get(e.target)
            if (!a || !b) return null
            return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={e.critical ? '#ef4444' : '#134e4a'} strokeWidth={e.critical ? 1.8 : 1.2} strokeDasharray={e.critical ? '4 3' : ''} opacity={0.9} />
          })}
          {nodes.map(n => {
            const pos = positions.get(n.id)!
            const c = color(n)
            return (
              <g key={n.id}>
                <circle cx={pos.x} cy={pos.y} r={14} fill="#0b1220" stroke={c} strokeWidth={1.6} />
                <circle cx={pos.x} cy={pos.y} r={4} fill={c} />
                <text x={pos.x} y={pos.y + 28} textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">{n.ip}</text>
              </g>
            )
          })}
        </svg>
      )}
      <div className="mt-2 flex justify-between border-t border-slate-800 pt-2 text-[10px] text-slate-500">
        <span>{topology.nodes.length} équipements · {topology.edges.length} liens</span>
        <button className="text-sky-400 hover:underline" onClick={onOpenMap}>Carte complète →</button>
      </div>
    </div>
  )
}

// ────────────────────────── KPI strip ──────────────────────────

function Kpis({ kpis }: { kpis: Operations['kpis'] }) {
  const items = [
    { label: 'Findings actifs', value: kpis.active_findings, sub: 'hors faux positifs', icon: ShieldAlert, color: 'text-sky-400' },
    { label: 'Critiques', value: kpis.critical_findings, sub: `${kpis.kev_findings} CISA KEV`, icon: AlertTriangle, color: 'text-red-400' },
    { label: 'Alertes ouvertes', value: kpis.open_alerts, sub: 'règles de détection', icon: Activity, color: 'text-amber-400' },
    { label: 'Hôtes joignables', value: `${kpis.hosts_up}/${kpis.hosts_total}`, sub: `dispo ${pct(kpis.availability_pct)}`, icon: Wifi, color: 'text-emerald-400' },
  ]
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
      {items.map(i => {
        const Icon = i.icon
        return (
          <div key={i.label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
            <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">
              {i.label}<Icon className={`h-3.5 w-3.5 ${i.color}`} />
            </div>
            <div className="mt-1 text-2xl font-bold text-slate-100">{i.value}</div>
            <div className="text-[10px] text-slate-500">{i.sub}</div>
          </div>
        )
      })}
    </div>
  )
}

// ────────────────────────── threat radar ──────────────────────────

function ThreatRadar({ alerts }: { alerts: Operations['recent_alerts'] }) {
  return (
    <div className="card overflow-x-auto">
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold"><Radar className="h-4 w-4 text-sky-400" /> Radar de menaces</h3>
      <table className="w-full text-left text-xs">
        <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
          <tr><th className="py-2">Équipement</th><th>Incident</th><th>Type</th><th>Sévérité</th><th>Heure</th></tr>
        </thead>
        <tbody>
          {alerts.map(a => (
            <tr key={a.id} className="border-b border-slate-800/60">
              <td className="py-2 font-mono text-sky-300">{a.ip || 'global'}</td>
              <td className="font-mono text-slate-300">{a.incident}</td>
              <td className="max-w-[220px] truncate" title={a.description}>{a.rule_id}</td>
              <td><SeverityBadge value={a.severity} /></td>
              <td className="text-slate-400">{shortTime(a.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {alerts.length === 0 && <Empty text="Aucune alerte ouverte. Le radar s'alimente des règles de détection exécutées." />}
    </div>
  )
}

// ────────────────────────── incident timeline ──────────────────────────

function IncidentTimeline({ alerts, onAction }: { alerts: Operations['recent_alerts']; onAction: (id: string, status: string) => Promise<void> }) {
  const [busy, setBusy] = useState('')
  async function act(id: string, status: string) {
    setBusy(id)
    try { await onAction(id, status) } finally { setBusy('') }
  }
  return (
    <div className="card">
      <h3 className="mb-3 text-sm font-semibold">Incidents récents</h3>
      <div className="space-y-3">
        {alerts.map(a => (
          <div key={a.id} className="relative border-l border-slate-800 pl-3">
            <span className={`absolute -left-[5px] top-1 h-2.5 w-2.5 rounded-full ${
              a.severity === 'critical' ? 'bg-red-500' : a.severity === 'high' ? 'bg-orange-500' : a.severity === 'medium' ? 'bg-amber-500' : 'bg-slate-500'
            }`} />
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-slate-300">{a.incident}</span>
              <span className="text-[10px] text-slate-500">{shortTime(a.created_at)}</span>
            </div>
            <div className="truncate text-[11px] text-slate-400" title={a.title}>{a.title}</div>
            <div className="mt-1 flex items-center gap-1.5">
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[9px] uppercase tracking-wide text-slate-400">{a.status}</span>
              {a.status === 'open' && (
                <>
                  <button disabled={busy === a.id} className="text-[10px] text-sky-400 hover:underline" onClick={() => act(a.id, 'acknowledged')}>Acquitter</button>
                  <button disabled={busy === a.id} className="text-[10px] text-emerald-400 hover:underline" onClick={() => act(a.id, 'resolved')}>Résoudre</button>
                </>
              )}
            </div>
          </div>
        ))}
        {alerts.length === 0 && <p className="text-xs text-slate-500">Aucun incident ouvert.</p>}
      </div>
    </div>
  )
}

// ────────────────────────── trend ──────────────────────────

function VolumeTrend({ trend }: { trend: Operations['trend'] }) {
  const data = trend.map(t => ({ ...t, jour: dayLabel(t.date) }))
  const empty = data.every(d => d.alertes === 0 && d.findings === 0 && d.sauvegardes === 0)
  return (
    <div className="card">
      <h3 className="mb-1 text-sm font-semibold">Tendance sur 7 jours</h3>
      <p className="mb-2 text-[10px] text-slate-500">Éléments créés par jour (données réelles)</p>
      {empty ? (
        <div className="flex h-40 items-center justify-center text-xs text-slate-500">Aucune activité enregistrée sur la période.</div>
      ) : (
        <div className="h-40">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -22 }}>
              <defs>
                <linearGradient id="gAlerts" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f97316" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="#f97316" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gFindings" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="jour" stroke="#64748b" fontSize={10} />
              <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
              <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', fontSize: 11 }} />
              <Area type="monotone" dataKey="alertes" name="Alertes" stroke="#f97316" fill="url(#gAlerts)" />
              <Area type="monotone" dataKey="findings" name="Findings" stroke="#38bdf8" fill="url(#gFindings)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}

// ────────────────────────── event feed ──────────────────────────

function EventFeed({ events }: { events: EventMessage[] }) {
  return (
    <div className="card">
      <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold"><Activity className="h-4 w-4 text-sky-400" /> Flux temps réel</h3>
      <div className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
        {[...events].reverse().slice(0, 12).map(e => (
          <div key={e.id} className="flex items-center justify-between gap-2 rounded bg-slate-950/60 px-2 py-1.5 text-[10px]">
            <span className="truncate font-mono text-sky-300">{e.type}</span>
            <span className="shrink-0 text-slate-500">{shortTime(e.timestamp)}</span>
          </div>
        ))}
        {events.length === 0 && <p className="text-xs text-slate-500">Aucun événement. Lancez une analyse ou une supervision.</p>}
      </div>
    </div>
  )
}

// ────────────────────────── main view ──────────────────────────

export default function Overview({ onNavigate, events }: { onNavigate: (s: Section) => void; events: EventMessage[] }) {
  const [data, setData] = useState<Operations | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try { setData(await api<Operations>('/dashboard/operations')); setError('') }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function refresh() {
    setBusy(true)
    try { await load() } finally { setBusy(false) }
  }

  async function alertAction(id: string, status: string) {
    await patch(`/monitoring/alerts/${id}`, { status })
    await load()
  }

  if (error && !data) return <div className="card text-red-300">{error}</div>
  if (!data) return <div className="card text-slate-400">Chargement des données réelles…</div>

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.2em] text-sky-400">
            <Gauge className="h-3.5 w-3.5" /> Centre opérationnel de sécurité
          </div>
          <h2 className="mt-1 text-xl font-bold text-slate-100">Surveiller. Enquêter. Prioriser. Résoudre.</h2>
          <p className="text-xs text-slate-400">
            Pilotage des incidents, de la topologie et des menaces sur le périmètre autorisé · dernière actualisation {fmtDate(data.generated_at)}
          </p>
        </div>
        <div className="flex gap-2">
          <button className="btn-ghost flex items-center gap-2" onClick={refresh} disabled={busy}>
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} /> Actualiser
          </button>
          <button className="btn flex items-center gap-2" onClick={() => onNavigate('reports')}>
            <FileText className="h-3.5 w-3.5" /> Générer un rapport
          </button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-950/50 px-4 py-2 text-xs text-red-200">{error}</div>}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="space-y-5 xl:col-span-3">
          <div className="card">
            <div className="mb-1 flex items-center justify-between">
              <h3 className="text-sm font-semibold">Santé des incidents</h3>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[9px] uppercase text-slate-400">live</span>
            </div>
            <HealthGauge health={data.health} kpis={data.kpis} />
          </div>
          <AiInvestigation summary={data.ai_summary} onOpenAssistant={() => onNavigate('assistant')} />
          <Attribution items={data.attribution} />
        </div>

        <div className="space-y-5 xl:col-span-6">
          <Topology topology={data.topology} onOpenMap={() => onNavigate('scanner')} />
          <Kpis kpis={data.kpis} />
          <ThreatRadar alerts={data.recent_alerts} />
        </div>

        <div className="space-y-5 xl:col-span-3">
          <IncidentTimeline alerts={data.recent_alerts} onAction={alertAction} />
          <VolumeTrend trend={data.trend} />
          <EventFeed events={events} />
        </div>
      </div>
    </div>
  )
}
