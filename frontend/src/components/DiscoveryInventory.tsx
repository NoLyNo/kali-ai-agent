import { useCallback, useEffect, useMemo, useState } from 'react'
import { CircleStop, Play, Radar, Search } from 'lucide-react'
import { api, post } from '../api'
import { Empty, ErrorBox, fmtDate } from './common'
import DeviceDetail from './DeviceDetail'

interface Device {
  host_id: string
  ip: string
  mac: string | null
  hostname: string | null
  vendor: string | null
  vendor_source: string | null
  device_type: string
  os_guess: string | null
  reachability: string
  identification_status: string
  confidence: number | null
  management_status: string
  services: Array<{ port: number; protocol: string; name: string | null; product: string | null }>
  service_count: number
  discovery_source: string | null
  first_seen: string | null
  last_seen: string | null
}

interface Job {
  id: string
  target_cidr: string
  status: string
  progress: Record<string, any>
  error: string
  created_at: string
  started_at: string | null
  finished_at: string | null
}

const METHODS = [
  { id: 'arp', label: 'ARP (couche 2)' },
  { id: 'icmp', label: 'ICMP (ping)' },
  { id: 'tcp', label: 'TCP (ports sûrs)' },
]

function LifecycleBadges({ device }: { device: Device }) {
  const states: Array<{ label: string; tone: string; title: string }> = [
    { label: 'Découvert', tone: 'bg-sky-600/25 text-sky-300', title: 'Présent dans l’inventaire (source de découverte)' },
    {
      label: device.identification_status === 'identified' ? 'Identifié' : 'Non identifié',
      tone: device.identification_status === 'identified' ? 'bg-emerald-600/25 text-emerald-300' : 'bg-slate-700/40 text-slate-400',
      title: `identification_status=${device.identification_status}${device.confidence !== null ? ` · confiance ${device.confidence}` : ''}`,
    },
    {
      label: device.reachability === 'up' ? 'Joignable' : 'Injoignable',
      tone: device.reachability === 'up' ? 'bg-emerald-600/25 text-emerald-300' : 'bg-red-600/25 text-red-300',
      title: `reachability=${device.reachability}`,
    },
    {
      label: device.management_status === 'authenticated' || device.management_status === 'managed' ? 'Authentifié' : 'Non authentifié',
      tone: device.management_status === 'authenticated' || device.management_status === 'managed' ? 'bg-emerald-600/25 text-emerald-300' : 'bg-slate-700/40 text-slate-400',
      title: 'Un port ouvert ne prouve jamais une authentification',
    },
    {
      label: device.management_status === 'managed' ? 'Géré' : 'Non géré',
      tone: device.management_status === 'managed' ? 'bg-emerald-600/25 text-emerald-300' : 'bg-slate-700/40 text-slate-400',
      title: `management_status=${device.management_status}`,
    },
  ]
  return (
    <div className="flex flex-wrap gap-1">
      {states.map(state => (
        <span key={state.label} title={state.title} className={`rounded px-1.5 py-0.5 text-[9px] font-semibold ${state.tone}`}>{state.label}</span>
      ))}
    </div>
  )
}

export default function DiscoveryInventory() {
  const [devices, setDevices] = useState<Device[]>([])
  const [jobs, setJobs] = useState<Job[]>([])
  const [detail, setDetail] = useState<any>(null)
  const [findingCounts, setFindingCounts] = useState<Record<string, number>>({})
  const [cidr, setCidr] = useState('127.0.0.1/32')
  const [methods, setMethods] = useState<string[]>(['arp', 'icmp'])
  const [discoveryMode, setDiscoveryMode] = useState<'auto' | 'extended' | 'manual'>('auto')
  const [localScopes, setLocalScopes] = useState<any>(null)
  const [extendedSubnets, setExtendedSubnets] = useState('')
  const [search, setSearch] = useState('')
  const [filterIdent, setFilterIdent] = useState('')
  const [filterMgmt, setFilterMgmt] = useState('')
  const [filterReach, setFilterReach] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')

  const load = useCallback(async () => {
    try {
      const [d, j, v] = await Promise.all([
        api<Device[]>('/discovery/devices'),
        api<Job[]>('/discovery/jobs'),
        api<any[]>('/vulnerabilities'),
      ])
      setDevices(d)
      setJobs(j)
      const counts: Record<string, number> = {}
      for (const finding of v) counts[finding.host_id] = (counts[finding.host_id] || 0) + 1
      setFindingCounts(counts)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])

  useEffect(() => {
    load()
    const timer = window.setInterval(load, 4000)
    return () => window.clearInterval(timer)
  }, [load])

  const runningJob = jobs.find(j => j.status === 'running' || j.status === 'queued') || null

  const dashboard = useMemo(() => ({
    total: devices.length,
    known: devices.filter(d => d.identification_status === 'identified').length,
    unknown: devices.filter(d => d.identification_status !== 'identified').length,
    online: devices.filter(d => d.reachability === 'up').length,
    unreachable: devices.filter(d => d.reachability !== 'up').length,
    managed: devices.filter(d => d.management_status === 'managed' || d.management_status === 'authenticated').length,
    noAccess: devices.filter(d => d.management_status === 'unmanaged').length,
    withFindings: devices.filter(d => (findingCounts[d.host_id] || 0) > 0).length,
  }), [devices, findingCounts])

  const filtered = useMemo(() => devices.filter(d =>
    (search === '' || `${d.ip} ${d.mac || ''} ${d.hostname || ''} ${d.vendor || ''} ${d.device_type}`.toLowerCase().includes(search.toLowerCase())) &&
    (filterIdent === '' || d.identification_status === filterIdent) &&
    (filterMgmt === '' || d.management_status === filterMgmt) &&
    (filterReach === '' || d.reachability === filterReach),
  ), [devices, search, filterIdent, filterMgmt, filterReach])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { const res = await fn(); setNotice(message); await load(); return res }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function startDiscovery() {
    await act('start', () => post('/discovery/start', { cidr, methods }), 'Découverte lancée (périmètre vérifié côté serveur).')
  }

  async function previewLocalScopes() {
    setError('')
    try { setLocalScopes(await api('/discovery/local-scopes')) } catch (e: any) { setError(e.message) }
  }

  async function startAutoDiscovery() {
    await previewLocalScopes()
    await act('start-auto', () => post('/discovery/auto/start', {}), 'Découverte automatique lancée sur les plages locales autorisées.')
  }

  async function startExtendedDiscovery() {
    const subnets = extendedSubnets.split(',').map(s => s.trim()).filter(Boolean)
    if (subnets.length === 0) { setError('Saisissez au moins une plage autorisée.'); return }
    await act('start-extended', () => post('/discovery/extended/start', { subnets, methods }), 'Découverte étendue lancée (plages revérifiées).')
  }

  async function cancelDiscovery() {
    if (!runningJob) return
    await act('cancel', () => post(`/discovery/jobs/${runningJob.id}/cancel`, {}), 'Annulation demandée (coopérative).')
  }

  async function identify(device: Device) {
    const result = await act(`identify-${device.host_id}`, () => post(`/discovery/devices/${device.host_id}/identify`, {}), 'Identification exécutée.')
    if (result) setNotice(`Identification : ${result.device_type} · confiance ${result.confidence} · ${result.identification_status}`)
  }

  async function openDetail(device: Device) {
    try { setDetail(await api(`/discovery/devices/${device.host_id}`)) } catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-4">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Radar className="h-4 w-4 text-sky-400" /> Découverte réseau</h2>
          {runningJob && (
            <span className="flex items-center gap-2 text-[11px] text-sky-300">
              <span className="h-2 w-2 animate-pulse rounded-full bg-sky-400" /> job {runningJob.id.slice(0, 8)}… · {runningJob.status} · {(runningJob.progress?.devices || []).length} équipement(s)
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {([['auto', 'AUTO DISCOVERY'], ['extended', 'EXTENDED DISCOVERY'], ['manual', 'MANUAL DISCOVERY']] as const).map(([id, label]) => (
            <button key={id} onClick={() => { setDiscoveryMode(id); setError(''); setNotice('') }} className={`rounded-lg px-3 py-1.5 text-[11px] transition ${discoveryMode === id ? 'border border-sky-500/40 bg-sky-600/25 text-sky-200' : 'border border-slate-800 text-slate-400 hover:bg-slate-800/60'}`}>
              {label}
            </button>
          ))}
          <button className="ml-auto flex items-center gap-1 rounded-lg bg-red-600 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-red-500 disabled:opacity-50" onClick={cancelDiscovery} disabled={!runningJob || runningJob.status !== 'running' || !!busy}><CircleStop className="h-3.5 w-3.5" /> Annuler</button>
        </div>

        {discoveryMode === 'auto' && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <button className="btn flex items-center gap-1" onClick={startAutoDiscovery} disabled={!!busy || !!runningJob}><Radar className="h-3.5 w-3.5" /> AUTO DISCOVER</button>
              <button className="btn-ghost text-[11px]" onClick={previewLocalScopes}>Aperçu interfaces / plages</button>
              <span className="text-[10px] text-slate-500">Aucune saisie d'IP requise · seules les plages locales déjà autorisées sont sondées.</span>
            </div>
            {localScopes && (
              <div className="grid gap-2 text-[11px] md:grid-cols-2">
                <div className="rounded border border-slate-800 p-2">
                  <div className="mb-1 text-[9px] uppercase tracking-wider text-slate-500">Interfaces ({localScopes.interfaces.length}) · passerelle {localScopes.default_gateway || 'inconnue'}</div>
                  {localScopes.interfaces.map((i: any) => (
                    <div key={i.name} className="flex justify-between gap-2 text-slate-400">
                      <span>{i.name} <span className="text-slate-600">{i.type}</span></span>
                      <span>{i.is_up === false ? 'down' : 'up'} · {i.ipv4.map((a: any) => `${a.address}/${a.prefix}`).join(', ') || 'aucune IPv4'}</span>
                    </div>
                  ))}
                </div>
                <div className="rounded border border-slate-800 p-2">
                  <div className="mb-1 text-[9px] uppercase tracking-wider text-slate-500">Plages dérivées</div>
                  {(localScopes.scopes || []).map((s: any) => (
                    <div key={s.cidr} className="flex items-center justify-between gap-2">
                      <span className="font-mono text-slate-300">{s.cidr}</span>
                      <span className={s.runnable ? 'text-emerald-300' : s.eligible ? 'text-amber-300' : 'text-slate-500'} title={s.reason}>
                        {s.runnable ? 'prête' : s.eligible ? 'trop large' : 'proposée (non autorisée)'}
                      </span>
                    </div>
                  ))}
                  {(localScopes.scopes || []).length === 0 && <div className="text-slate-500">Aucune plage directement connectée détectée.</div>}
                  <div className="mt-1 text-[9px] text-slate-600">{localScopes.note}</div>
                </div>
              </div>
            )}
          </div>
        )}

        {discoveryMode === 'extended' && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[260px] flex-1">
              <label className="mb-1 block text-xs text-slate-400">Sous-réseaux explicitement autorisés (virgules)</label>
              <input className="input" value={extendedSubnets} onChange={e => setExtendedSubnets(e.target.value)} placeholder="192.168.10.0/24, 192.168.20.0/24" />
            </div>
            <button className="btn" onClick={startExtendedDiscovery} disabled={!!busy || !!runningJob}>Lancer</button>
            <span className="pb-2 text-[10px] text-slate-500">Chaque plage est revérifiée contre AUTHORIZED_NETWORKS.</span>
          </div>
        )}

        {discoveryMode === 'manual' && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[220px] flex-1">
              <label className="mb-1 block text-xs text-slate-400">Réseau autorisé (CIDR)</label>
              <input className="input" value={cidr} onChange={e => setCidr(e.target.value)} placeholder="192.168.1.0/24" />
            </div>
            <div className="flex flex-wrap gap-2 pb-1">
              {METHODS.map(m => (
                <label key={m.id} className="flex items-center gap-1 text-[11px] text-slate-400">
                  <input type="checkbox" checked={methods.includes(m.id)} onChange={e => setMethods(prev => e.target.checked ? [...prev, m.id] : prev.filter(x => x !== m.id))} />
                  {m.label}
                </label>
              ))}
            </div>
            <button className="btn flex items-center gap-1" onClick={startDiscovery} disabled={!!busy || !!runningJob}><Play className="h-3.5 w-3.5" /> Démarrer</button>
          </div>
        )}
        <p className="text-[10px] text-slate-500">Périmètre vérifié côté serveur (AUTHORIZED_NETWORKS) · un seul job à la fois · annulation coopérative en fin d'étape bornée.</p>
        {jobs.length > 0 && (
          <div className="max-h-28 overflow-y-auto text-[10px] text-slate-500">
            {jobs.slice(0, 8).map(j => (
              <div key={j.id} className="flex justify-between border-b border-slate-800/60 py-0.5">
                <span className="font-mono">{j.id.slice(0, 8)}… · {j.target_cidr}</span>
                <span>{j.status} · {fmtDate(j.created_at)}{j.error ? ` · ${j.error.slice(0, 60)}` : ''}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
        {[
          ['Équipements', dashboard.total], ['Identifiés', dashboard.known], ['Inconnus', dashboard.unknown],
          ['En ligne', dashboard.online], ['Injoignables', dashboard.unreachable], ['Gérés', dashboard.managed],
          ['Sans accès gestion', dashboard.noAccess], ['Avec findings', dashboard.withFindings],
        ].map(([label, value]) => (
          <div key={String(label)} className="rounded-xl border border-slate-800 bg-slate-900/70 p-2.5">
            <div className="text-[9px] uppercase tracking-wider text-slate-500">{label}</div>
            <div className="text-xl font-bold text-slate-100">{value as number}</div>
          </div>
        ))}
      </div>

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">Équipements découverts ({filtered.length}/{devices.length})</h2>
          <div className="relative ml-auto">
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-slate-500" />
            <input className="input pl-7 text-xs" placeholder="IP, MAC, nom, constructeur…" value={search} onChange={e => setSearch(e.target.value)} />
          </div>
          <select className="input max-w-[170px] text-xs" value={filterIdent} onChange={e => setFilterIdent(e.target.value)}>
            <option value="">Identification</option><option value="identified">identifié</option><option value="uncertain">incertain</option><option value="unknown">inconnu</option>
          </select>
          <select className="input max-w-[170px] text-xs" value={filterMgmt} onChange={e => setFilterMgmt(e.target.value)}>
            <option value="">Gestion</option><option value="unmanaged">non géré</option><option value="reachable">joignable</option><option value="authenticated">authentifié</option><option value="managed">géré</option>
          </select>
          <select className="input max-w-[150px] text-xs" value={filterReach} onChange={e => setFilterReach(e.target.value)}>
            <option value="">Joignabilité</option><option value="up">en ligne</option><option value="down">injoignable</option><option value="unknown">inconnue</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
              <tr><th className="py-2">IP</th><th>MAC</th><th>Nom</th><th>Constructeur</th><th>Type</th><th>OS</th><th>Services</th><th>Statuts</th><th>Dernière vue</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {filtered.map(d => (
                <tr key={d.host_id} className="border-b border-slate-800/60 align-top">
                  <td className="py-1.5 font-mono text-sky-300">{d.ip}</td>
                  <td className="font-mono text-[10px] text-slate-400">{d.mac || '—'}</td>
                  <td className="text-slate-300">{d.hostname || '—'}</td>
                  <td className="text-slate-400">{d.vendor || '—'}{d.vendor_source ? <span className="text-[9px] text-slate-600"> ({d.vendor_source})</span> : ''}</td>
                  <td className="text-slate-400">{d.device_type}</td>
                  <td className="text-slate-400">{d.os_guess || '—'}</td>
                  <td className="max-w-[160px] truncate text-[10px] text-slate-400" title={d.services.map(s => `${s.port}/${s.protocol} ${s.name || ''}`).join(', ')}>{d.service_count} · {d.services.slice(0, 3).map(s => s.port).join(', ')}{d.service_count > 3 ? '…' : ''}</td>
                  <td><LifecycleBadges device={d} /></td>
                  <td className="text-[10px] text-slate-500">{fmtDate(d.last_seen)}</td>
                  <td>
                    <div className="flex flex-wrap gap-1">
                      <button className="btn-ghost text-[10px]" onClick={() => openDetail(d)}>Détails</button>
                      <button className="btn-ghost text-[10px]" onClick={() => identify(d)} disabled={busy === `identify-${d.host_id}`}>Identifier</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {filtered.length === 0 && <Empty text="Aucun équipement ne correspond (lancez une découverte ou ajustez les filtres)." />}
        </div>
      </div>

      {detail && <DeviceDetail hostId={detail.host_id} onClose={() => setDetail(null)} />}
    </div>
  )
}
