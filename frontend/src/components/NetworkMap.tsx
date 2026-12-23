import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import type { Host, Topology } from '../types'
import { Empty, fmtDate, StatusBadge } from './common'

export default function NetworkMap() {
  const [topology, setTopology] = useState<Topology | null>(null)
  const [hosts, setHosts] = useState<Host[]>([])
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const [t, h] = await Promise.all([api<Topology>('/topology'), api<Host[]>('/hosts')])
      setTopology(t); setHosts(h); setError('')
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  return (
    <div className="space-y-6">
      {error && <div className="card text-red-300">{error}</div>}
      <div className="card">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-sm font-semibold">Cartographie L3 (relations découvertes)</h2>
          <button className="btn-ghost" onClick={load}>Actualiser</button>
        </div>
        {!topology || topology.nodes.length === 0 ? (
          <Empty text="Aucun équipement découvert. Lancez une découverte autorisée dans l'onglet Scanner réseau." />
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {topology.nodes.map(n => (
              <div key={n.id} className="rounded-lg border border-slate-700 bg-slate-950/70 p-4">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-semibold text-sky-300">{n.ip}</span>
                  <StatusBadge value={n.status} />
                </div>
                <div className="mt-2 space-y-1 text-xs text-slate-400">
                  <div>Nom : {n.hostname || '—'}</div>
                  <div>MAC : {n.mac || '—'}</div>
                  <div>Constructeur : {n.vendor || '—'}</div>
                </div>
              </div>
            ))}
          </div>
        )}
        {topology && topology.edges.length > 0 && (
          <div className="mt-4 border-t border-slate-800 pt-3 text-xs text-slate-400">
            {topology.edges.length} lien(s) : {topology.edges.map(e => `${e.source} ↔ ${e.target} (${e.relation})`).join(', ')}
          </div>
        )}
      </div>

      <div className="card overflow-x-auto">
        <h2 className="mb-4 text-sm font-semibold">Inventaire des équipements</h2>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr><th className="py-2">IP</th><th>MAC</th><th>Nom</th><th>Constructeur</th><th>OS</th><th>Source</th><th>Ports</th><th>Statut</th><th>Dernière vue</th></tr>
          </thead>
          <tbody>
            {hosts.map(h => (
              <tr key={h.id} className="border-b border-slate-800/60">
                <td className="py-2 font-mono text-sky-300">{h.ip}</td>
                <td>{h.mac || '—'}</td>
                <td>{h.hostname || '—'}</td>
                <td>{h.vendor || '—'}</td>
                <td>{h.os_guess || '—'}</td>
                <td>{h.discovery_source || '—'}</td>
                <td>{h.open_ports}</td>
                <td><StatusBadge value={h.status} /></td>
                <td>{fmtDate(h.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {hosts.length === 0 && <Empty text="Inventaire vide." />}
      </div>
    </div>
  )
}
