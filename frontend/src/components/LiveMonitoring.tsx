import { useCallback, useEffect, useState } from 'react'
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, patch, post } from '../api'
import type { Alert, EventMessage } from '../types'
import { Empty, ErrorBox, SeverityBadge, fmtDate } from './common'

interface SnapshotHost {
  host_id: string
  ip: string
  status: string
  availability_pct: number | null
  avg_latency_ms: number | null
  samples: Array<{ timestamp: string; reachable: boolean; latency_ms: number | null; packet_loss_pct: number | null }>
}

export default function LiveMonitoring({ events }: { events: EventMessage[] }) {
  const [snapshot, setSnapshot] = useState<SnapshotHost[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [target, setTarget] = useState('127.0.0.1')

  const load = useCallback(async () => {
    try {
      const [snap, al] = await Promise.all([
        api<{ hosts: SnapshotHost[] }>('/monitoring/snapshot'),
        api<Alert[]>('/monitoring/alerts'),
      ])
      setSnapshot(snap.hosts); setAlerts(al); setError('')
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function poll() {
    setError(''); setNotice('')
    try {
      const res = await post(`/monitoring/poll?target=${encodeURIComponent(target)}`, {})
      setNotice(JSON.stringify(res.detection))
      await load()
    } catch (e: any) { setError(`${e.code}: ${e.message}`) }
  }

  async function setAlertStatus(id: string, status: string) {
    try { await patch(`/monitoring/alerts/${id}`, { status }); await load() }
    catch (e: any) { setError(e.message) }
  }

  const series = snapshot.flatMap(h => h.samples.map((s, i) => ({
    label: `${h.ip} #${i + 1}`,
    ip: h.ip,
    latence: s.latency_ms,
    perte: s.packet_loss_pct,
  })))

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-sky-500/40 bg-sky-950/40 px-4 py-3 text-xs text-sky-200">{notice}</div>}
      <div className="card flex flex-wrap items-end gap-3">
        <div className="flex-1">
          <label className="mb-1 block text-xs text-slate-400">Cible autorisée à sonder</label>
          <input className="input" value={target} onChange={e => setTarget(e.target.value)} />
        </div>
        <button className="btn" onClick={poll}>Sonder &amp; évaluer les règles</button>
        <button className="btn-ghost" onClick={load}>Actualiser</button>
      </div>

      <div className="card">
        <h2 className="mb-4 text-sm font-semibold">Latence et perte de paquets mesurées</h2>
        {series.length === 0 ? <Empty text="Aucune mesure enregistrée. Lancez une sonde pour obtenir des données réelles." /> : (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155' }} />
                <Legend />
                <Line type="monotone" dataKey="latence" name="Latence (ms)" stroke="#38bdf8" />
                <Line type="monotone" dataKey="perte" name="Perte (%)" stroke="#f97316" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card overflow-x-auto">
          <h2 className="mb-3 text-sm font-semibold">Alertes ({alerts.length})</h2>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400"><tr><th className="py-2">Règle</th><th>Sévérité</th><th>Description</th><th>Action</th></tr></thead>
            <tbody>
              {alerts.map(a => (
                <tr key={a.id} className="border-b border-slate-800/60">
                  <td className="py-2 font-mono text-sky-300">{a.rule_id}</td>
                  <td><SeverityBadge value={a.severity} /></td>
                  <td className="max-w-xs truncate" title={a.description}>{a.description}</td>
                  <td>
                    {a.status === 'open' ? (
                      <button className="btn-ghost" onClick={() => setAlertStatus(a.id, 'acknowledged')}>Acquitter</button>
                    ) : <span className="text-slate-500">{a.status}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {alerts.length === 0 && <Empty text="Aucune alerte." />}
        </div>
        <div className="card">
          <h2 className="mb-3 text-sm font-semibold">Flux temps réel ({events.length})</h2>
          <div className="max-h-72 space-y-2 overflow-y-auto">
            {events.slice(-20).reverse().map(e => (
              <div key={e.id} className="rounded border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                <span className="font-mono text-sky-300">{e.type}</span>
                <span className="ml-2 text-slate-500">{fmtDate(e.timestamp)}</span>
              </div>
            ))}
            {events.length === 0 && <Empty text="Aucun événement reçu." />}
          </div>
        </div>
      </div>
    </div>
  )
}
