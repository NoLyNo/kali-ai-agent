import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, post } from '../api'
import type { AgentInfo } from '../types'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'
import AutonomyPanel from './AutonomyPanel'
import AgentLifecyclePill from './AgentLifecyclePill'

interface TaskRow {
  id: string
  agent: string
  action: string
  status: string
  requested_by: string | null
  trace_id: string
  created_at: string
  error: string | null
}

const PAYLOAD_PRESETS: Record<string, Record<string, unknown>> = {
  'NetworkDiscoveryAgent.discover': { target: '127.0.0.1' },
  'NetworkScannerAgent.scan': { target: '127.0.0.1', ports: '22,80,443', tool: 'auto' },
  'VulnerabilityAnalysisAgent.correlate': {},
  'VulnerabilityAnalysisAgent.sync_feeds': { feeds: ['cisa_kev', 'epss'] },
  'VulnerabilityAnalysisAgent.set_status': { finding_id: '<id>', status: 'false_positive', note: 'Revue' },
  'ConfigurationAuditAgent.backup': { host_id: '<host-id>', vendor: 'cisco_ios', protocol: 'local', filename: 'running.conf' },
  'NetworkMonitoringAgent.probe': { target: '127.0.0.1' },
  'NetworkMonitoringAgent.snapshot': {},
  'ThreatDetectionAgent.evaluate': {},
  'AISecurityAdvisor.advise': { message: 'Quelles sont les vulnérabilités critiques ?' },
  'KnowledgeAgent.search': { query: 'SSH', top_k: 5 },
  'ReportingAgent.generate': { title: "Rapport d'audit", format: 'html' },
}

const STATUS_GROUP: Record<string, string> = {
  completed: 'up',
  running: 'potential',
  queued: 'unverified',
  denied: 'denied',
  failed: 'failed',
}

export default function AgentsConsole({
  lifecycle,
  lifecycleBusy,
  onLifecycle,
}: {
  lifecycle?: any
  lifecycleBusy?: boolean
  onLifecycle?: (action: 'start' | 'stop') => void
}) {
  const [agents, setAgents] = useState<AgentInfo[]>([])
  const [agent, setAgent] = useState('')
  const [action, setAction] = useState('')
  const [payload, setPayload] = useState('{}')
  const [tasks, setTasks] = useState<TaskRow[]>([])
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const [a, t] = await Promise.all([
        api<{ agents: AgentInfo[] }>('/agents'),
        api<TaskRow[]>('/tasks'),
      ])
      setAgents(a.agents)
      setTasks(t)
      setAgent(prev => {
        if (prev) return prev
        const first = a.agents[0]
        if (first) { setAction(first.actions[0] || ''); return first.name }
        return ''
      })
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  const current = useMemo(() => agents.find(a => a.name === agent), [agents, agent])

  useEffect(() => {
    if (!agent || !action) return
    const preset = PAYLOAD_PRESETS[`${agent}.${action}`]
    setPayload(JSON.stringify(preset ?? {}, null, 2))
  }, [agent, action])

  async function run() {
    setBusy(true); setError(''); setResult(null)
    try {
      const parsed = payload.trim() ? JSON.parse(payload) : {}
      setResult(await post('/tasks', { agent, action, payload: parsed }))
      await load()
    } catch (e: any) {
      setError(e.message.startsWith('Unexpected') ? `Payload JSON invalide : ${e.message}` : `${e.code || ''} ${e.message}`.trim())
    } finally { setBusy(false) }
  }

  async function inspect(id: string) {
    try { setResult(await api(`/tasks/${id}`)); setError('') }
    catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-6">
      <AgentLifecyclePill lifecycle={lifecycle ?? null} busy={Boolean(lifecycleBusy)} detailed onControl={onLifecycle ?? (() => {})} />
      <AutonomyPanel />
      <ErrorBox error={error} />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="card space-y-3 xl:col-span-2">
          <h2 className="text-sm font-semibold">Console d'exécution des agents</h2>
          <p className="text-xs text-slate-400">
            Chaque tâche est validée par l'orchestrateur (agent et action autorisés uniquement), tracée avec un
            <span className="font-mono text-sky-300"> trace_id </span> et consignée dans le journal d'audit.
          </p>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Agent</label>
              <select className="input" value={agent} onChange={e => {
                const next = e.target.value
                setAgent(next)
                const info = agents.find(a => a.name === next)
                setAction(info?.actions[0] || '')
              }}>
                {agents.map(a => <option key={a.name} value={a.name}>{a.name}</option>)}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Action autorisée</label>
              <select className="input" value={action} onChange={e => setAction(e.target.value)}>
                {(current?.actions || []).map(act => <option key={act} value={act}>{act}</option>)}
              </select>
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Payload JSON</label>
            <textarea className="input font-mono text-xs" rows={7} spellCheck={false} value={payload} onChange={e => setPayload(e.target.value)} />
          </div>
          <div className="flex items-center gap-2">
            <button className="btn" onClick={run} disabled={busy || !agent || !action}>{busy ? 'Exécution…' : 'Exécuter la tâche'}</button>
            <button className="btn-ghost" onClick={load}>Rafraîchir</button>
          </div>
        </div>

        <div className="card">
          <h2 className="mb-3 text-sm font-semibold">Agents chargés à la demande</h2>
          <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
            {agents.map(a => (
              <button
                key={a.name}
                onClick={() => { setAgent(a.name); setAction(a.actions[0] || '') }}
                className={`w-full rounded-lg border px-3 py-2 text-left text-xs transition ${
                  a.name === agent ? 'border-sky-500/50 bg-sky-600/10' : 'border-slate-800 hover:border-slate-600'
                }`}
              >
                <div className="font-semibold text-sky-300">{a.name}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {a.actions.map(act => <span key={act} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{act}</span>)}
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {result && (
        <div className="card">
          <div className="mb-3 flex flex-wrap items-center gap-3">
            <h2 className="text-sm font-semibold">Résultat</h2>
            {result.status && <StatusBadge value={STATUS_GROUP[result.status] ? result.status : result.status} />}
            {result.trace_id && <span className="font-mono text-xs text-slate-500">trace {result.trace_id}</span>}
            {result.duration_ms !== undefined && <span className="text-xs text-slate-500">{result.duration_ms} ms</span>}
          </div>
          {result.error && <div className="mb-2 rounded bg-red-950/60 px-3 py-2 text-xs text-red-300">{result.error}</div>}
          <pre className="max-h-80 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-300">{JSON.stringify(result.data ?? result, null, 2)}</pre>
        </div>
      )}

      <div className="card overflow-x-auto">
        <h2 className="mb-3 text-sm font-semibold">Historique des tâches ({tasks.length})</h2>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr><th className="py-2">Date</th><th>Agent</th><th>Action</th><th>Statut</th><th>Demandeur</th><th>Trace</th><th>Détail</th></tr>
          </thead>
          <tbody>
            {tasks.map(t => (
              <tr key={t.id} className="border-b border-slate-800/60">
                <td className="py-2">{fmtDate(t.created_at)}</td>
                <td className="text-sky-300">{t.agent}</td>
                <td className="font-mono">{t.action}</td>
                <td><StatusBadge value={STATUS_GROUP[t.status] || t.status} /></td>
                <td>{t.requested_by || '—'}</td>
                <td className="font-mono text-slate-500">{t.trace_id?.slice(0, 8)}</td>
                <td><button className="btn-ghost" onClick={() => inspect(t.id)}>Inspecter</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {tasks.length === 0 && <Empty text="Aucune tâche exécutée. Lancez la première depuis la console ci-dessus." />}
      </div>
    </div>
  )
}
