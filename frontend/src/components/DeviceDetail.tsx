import { useCallback, useEffect, useState } from 'react'
import { api, post } from '../api'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'
import DeviceConnectionPanel from './DeviceConnectionPanel'

const TABS = [
  { id: 'overview', label: 'Vue d’ensemble' },
  { id: 'interfaces', label: 'Interfaces' },
  { id: 'services', label: 'Services' },
  { id: 'connections', label: 'Connexions' },
  { id: 'configuration', label: 'Configuration' },
  { id: 'vulnerabilities', label: 'Vulnérabilités' },
  { id: 'monitoring', label: 'Supervision' },
  { id: 'security_audit', label: 'Audit de sécurité' },
  { id: 'history', label: 'Historique' },
] as const

type TabId = (typeof TABS)[number]['id']

export default function DeviceDetail({ hostId, onClose }: { hostId: string; onClose: () => void }) {
  const [tab, setTab] = useState<TabId>('overview')
  const [detail, setDetail] = useState<any>(null)
  const [interfaces, setInterfaces] = useState<any[]>([])
  const [configs, setConfigs] = useState<any>(null)
  const [vulns, setVulns] = useState<any[]>([])
  const [asmFindings, setAsmFindings] = useState<any[]>([])
  const [snapshot, setSnapshot] = useState<any>(null)
  const [collectResult, setCollectResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')

  const load = useCallback(async () => {
    try {
      const [d, i, c, v, a, s] = await Promise.all([
        api(`/discovery/devices/${hostId}`),
        api(`/discovery/devices/${hostId}/interfaces`),
        api(`/backups/hosts/${hostId}/versions`).catch(() => null),
        api<any[]>('/vulnerabilities'),
        api<any[]>('/attack-surface/findings'),
        api('/monitoring/snapshot').catch(() => null),
      ])
      setDetail(d)
      setInterfaces(i)
      setConfigs(c)
      setVulns(v.filter(f => f.host_id === hostId))
      setAsmFindings(a.filter(f => f.host_id === hostId))
      const host = s?.hosts?.find((h: any) => h.host_id === hostId)
      setSnapshot(host || null)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [hostId])

  useEffect(() => { load() }, [load])

  async function collect() {
    setBusy('interfaces'); setError('')
    try {
      const result = await post(`/discovery/devices/${hostId}/interfaces/collect`, {})
      setCollectResult(result)
      await load()
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  return (
    <div className="card space-y-3 text-xs">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">Détail · <span className="font-mono text-sky-300">{detail?.ip || hostId}</span></h3>
        <button className="btn-ghost text-[10px]" onClick={onClose}>Fermer</button>
      </div>
      <ErrorBox error={error} />

      <div className="flex flex-wrap gap-1">
        {TABS.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} className={`rounded px-2 py-1 text-[10px] transition ${tab === t.id ? 'bg-sky-600/25 text-sky-200 border border-sky-500/40' : 'border border-slate-800 text-slate-400 hover:bg-slate-800/60'}`}>
            {t.label}
          </button>
        ))}
      </div>

      {!detail ? <div className="text-slate-400">Chargement…</div> : (
        <div className="space-y-2">
          {tab === 'overview' && (
            <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
              {[
                ['IP', detail.ip], ['MAC', detail.mac || '—'], ['Nom', detail.hostname || '—'], ['Constructeur', detail.vendor || '—'],
                ['Type', detail.device_type], ['OS', detail.os_guess || '—'], ['Joignabilité', detail.reachability], ['Identification', detail.identification_status],
                ['Confiance', detail.confidence ?? 'n/a'], ['Gestion', detail.management_status], ['Première vue', fmtDate(detail.first_seen)], ['Dernière vue', fmtDate(detail.last_seen)],
              ].map(([label, value]) => (
                <div key={String(label)} className="rounded border border-slate-800 px-2 py-1">
                  <div className="text-[9px] uppercase tracking-wider text-slate-500">{label}</div>
                  <div className="text-slate-200">{String(value)}</div>
                </div>
              ))}
            </div>
          )}

          {tab === 'interfaces' && (
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <button className="btn-ghost text-[10px]" onClick={collect} disabled={busy === 'interfaces'}>{busy === 'interfaces' ? '…' : 'Collecter les interfaces'}</button>
                <span className="text-[10px] text-slate-500">Collecte réelle uniquement pour l'hôte local ; les interfaces distantes sont déclarées indisponibles.</span>
              </div>
              {collectResult && (
                <div className={`rounded border px-2 py-1 text-[11px] ${collectResult.status === 'ok' ? 'border-emerald-500/30 text-emerald-300' : 'border-amber-500/30 text-amber-300'}`}>
                  {collectResult.status === 'ok' ? `${collectResult.interfaces} interface(s) collectée(s) (${collectResult.source})` : collectResult.reason}
                </div>
              )}
              {interfaces.length === 0 ? <Empty text="Aucune interface enregistrée." /> : interfaces.map(i => (
                <div key={i.id} className="flex flex-wrap justify-between gap-2 rounded border border-slate-800 px-2 py-1 text-[11px]">
                  <span className="text-slate-200">{i.name}</span>
                  <span className="font-mono text-slate-400">{i.mac || '—'}</span>
                  <span className="text-slate-400">{(i.ip_addresses || []).join(', ') || '—'}</span>
                  <span className="text-slate-500">{i.status} · {i.source} · {fmtDate(i.last_seen)}</span>
                </div>
              ))}
            </div>
          )}

          {tab === 'services' && (
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-slate-800 text-[9px] uppercase tracking-wider text-slate-500"><tr><th className="py-1">Port</th><th>Protocole</th><th>Nom</th><th>Produit</th><th>Version</th></tr></thead>
              <tbody>
                {detail.services.map((s: any, i: number) => (
                  <tr key={i} className="border-b border-slate-800/60"><td className="py-0.5 text-sky-300">{s.port}</td><td>{s.protocol}</td><td className="text-slate-400">{s.name || '—'}</td><td className="text-slate-400">{s.product || '—'}</td><td className="text-slate-400">{s.version || '—'}</td></tr>
                ))}
              </tbody>
            </table>
          )}

          {tab === 'connections' && <DeviceConnectionPanel hostId={hostId} />}

          {tab === 'configuration' && (
            <div className="space-y-1">
              {!configs || configs.versions.length === 0 ? <Empty text="Aucune configuration sauvegardée pour cet équipement (collecte via la page Configurations)." /> : (
                <>
                  <div className="text-[10px] text-slate-500">{configs.versions_ok} version(s) valide(s) · {configs.collections} collecte(s)</div>
                  {configs.versions.slice(0, 10).map((v: any) => (
                    <div key={v.backup_id} className="flex flex-wrap justify-between gap-2 rounded border border-slate-800 px-2 py-1 text-[11px]">
                      <span className="text-sky-300">v{v.version ?? '—'}</span>
                      <span className="text-slate-400">{fmtDate(v.created_at)}</span>
                      <span className="text-slate-500">{v.byte_size} o · {v.vendor_adapter}</span>
                      <span className="text-slate-500">{v.diff ? `+${v.diff.added_lines}/−${v.diff.removed_lines} · ${v.diff.anomalies} anomalie(s)` : 'pas de diff'}</span>
                      <StatusBadge value={v.status} />
                    </div>
                  ))}
                </>
              )}
            </div>
          )}

          {tab === 'vulnerabilities' && (
            <div className="space-y-1">
              {vulns.length === 0 ? <Empty text="Aucun finding pour cet équipement." /> : vulns.slice(0, 20).map(f => (
                <div key={f.id} className="flex items-center justify-between gap-2 rounded border border-slate-800 px-2 py-1 text-[11px]">
                  <span className="truncate text-slate-300">{f.cve_id || ''} {f.title}</span>
                  <span className="flex shrink-0 gap-1"><SeverityBadge value={f.severity} /><span className="text-slate-500">{f.status}</span></span>
                </div>
              ))}
            </div>
          )}

          {tab === 'monitoring' && (
            <div className="space-y-1 text-[11px]">
              {!snapshot ? <Empty text="Aucune mesure de supervision pour cet équipement." /> : (
                <>
                  <div className="flex gap-3 text-slate-300">
                    <span>Statut : <StatusBadge value={snapshot.status} /></span>
                    <span>Disponibilité : {snapshot.availability_pct ?? 'n/a'}%</span>
                    <span>Latence moyenne : {snapshot.avg_latency_ms ?? 'n/a'} ms</span>
                    <span>Perte moyenne : {snapshot.avg_packet_loss_pct ?? 'n/a'}%</span>
                  </div>
                  {snapshot.samples.slice(-10).map((s: any, i: number) => (
                    <div key={i} className="text-[10px] text-slate-500">{fmtDate(s.timestamp)} · {s.reachable ? 'joignable' : 'injoignable'} · {s.latency_ms ?? 'n/a'} ms · perte {s.packet_loss_pct ?? 'n/a'}%</div>
                  ))}
                </>
              )}
            </div>
          )}

          {tab === 'security_audit' && (
            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Constats de surface d'attaque</div>
              {asmFindings.length === 0 ? <Empty text="Aucun constat de surface d'attaque pour cet équipement." /> : asmFindings.map(f => (
                <div key={f.id} className="rounded border border-slate-800 px-2 py-1 text-[11px]">
                  <div className="flex items-center justify-between gap-2"><span className="text-slate-300">{f.kind}{f.port ? ` · port ${f.port}` : ''}</span><span className="flex gap-1"><SeverityBadge value={f.severity} /><StatusBadge value={f.status === 'open' ? 'failed' : 'ok'} /></span></div>
                  <div className="text-[10px] text-slate-500">{f.recommendation}</div>
                </div>
              ))}
              <div className="text-[10px] uppercase tracking-wider text-slate-500">Faiblesses de configuration</div>
              {vulns.filter(f => f.source === 'config_audit').length === 0 ? <Empty text="Aucune faiblesse de configuration enregistrée." /> : vulns.filter(f => f.source === 'config_audit').slice(0, 10).map(f => (
                <div key={f.id} className="text-[11px] text-amber-300">• {f.title}</div>
              ))}
            </div>
          )}

          {tab === 'history' && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div>
                <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">Identification ({detail.identification_history.length})</div>
                {detail.identification_history.map((h: any, i: number) => <div key={i} className="text-[10px] text-slate-400">{fmtDate(h.at)} · {h.device_type} · {h.confidence} · {h.actor}</div>)}
              </div>
              <div>
                <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">Sources ({detail.discovery_sources.length})</div>
                {detail.discovery_sources.map((s: any, i: number) => <div key={i} className="text-[10px] text-slate-400">{s.source} · {s.count} obs. · {fmtDate(s.last)}</div>)}
              </div>
              <div>
                <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-500">Observations ({detail.observations.length})</div>
                <div className="max-h-32 overflow-y-auto">
                  {detail.observations.map((o: any, i: number) => <div key={i} className="text-[10px] text-slate-500">{fmtDate(o.observed_at)} · {o.source} · {o.confidence}</div>)}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
