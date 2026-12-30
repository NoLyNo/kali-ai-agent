import { useCallback, useEffect, useMemo, useState } from 'react'
import { Cpu, HardDrive, MemoryStick, Wrench } from 'lucide-react'
import { api, patch, post } from '../api'
import type { ResourcesStatus, ToolCatalog, ToolFiche } from '../types'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

interface DetectedTool {
  tool_id: string
  binary: string
  available: boolean
  version: string | null
  reason: string
  pilotable: boolean
  path: string | null
  team: string | null
}

function DetectionCard({ onOpenTerminal }: { onOpenTerminal?: (command: string) => void }) {
  const [detected, setDetected] = useState<{ detected_at: string | null; counts: Record<string, number>; tools: DetectedTool[]; note: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try { setDetected(await api('/tools/detected')) } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function detect() {
    setBusy(true); setError('')
    try { setDetected(await post('/tools/detect', {})) }
    catch (e: any) { setError(e.message) } finally { setBusy(false) }
  }

  return (
    <div className="card min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">Détection dynamique des outils Kali</h2>
        <div className="flex items-center gap-2 text-[10px] text-slate-500">
          {detected?.detected_at && <span>dernière détection : {fmtDate(detected.detected_at)}</span>}
          <button className="btn-ghost text-[11px]" onClick={detect} disabled={busy}>{busy ? '…' : 'Re-détecter'}</button>
        </div>
      </div>
      <ErrorBox error={error} />
      {!detected || detected.tools.length === 0 ? (
        <div className="flex flex-col items-center gap-2 py-6 text-xs text-slate-500">
          <span>Aucune détection depuis le démarrage.</span>
          <button className="btn text-[11px]" onClick={detect} disabled={busy}>Lancer la détection</button>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap gap-2 text-[10px]">
            <span className="badge bg-emerald-600/20 text-emerald-300">{detected.counts.available} disponibles</span>
            <span className="badge bg-sky-600/20 text-sky-300">{detected.counts.pilotable} pilotables</span>
            <span className="badge bg-slate-700/40 text-slate-300">{detected.counts.kali_tools_found} trouvés dans le PATH</span>
          </div>
          <div className="grid max-h-72 grid-cols-2 gap-1.5 overflow-y-auto pr-1 md:grid-cols-3 xl:grid-cols-4">
            {detected.tools.map(tool => (
              <div key={tool.tool_id} className="min-w-0 rounded border border-slate-800 px-2 py-1 text-[10px]">
                <div className="flex items-center justify-between gap-1">
                  <span className="flex min-w-0 items-center gap-1">
                    <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${tool.available ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                    <span className="truncate text-slate-300" title={tool.reason || tool.path || ''}>{tool.tool_id}</span>
                  </span>
                  {tool.version && <span className="shrink-0 text-slate-500">{tool.version}</span>}
                </div>
                <div className="mt-0.5 flex items-center justify-between gap-1">
                  <span className={tool.available ? 'text-emerald-300' : 'text-slate-500'}>{tool.available ? 'disponible' : 'indisponible'}</span>
                  {tool.pilotable && tool.available && onOpenTerminal ? (
                    <button className="text-sky-400 hover:underline" onClick={() => onOpenTerminal(tool.binary)}>Exécuter</button>
                  ) : (
                    <span className="text-slate-600">{tool.pilotable ? '' : 'non piloté'}</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </>
      )}
      <p className="text-[10px] text-slate-500">{detected?.note || 'La détection lit le PATH et le registre en liste blanche ; aucune installation automatique.'}</p>
    </div>
  )
}

const TEAM_COLORS: Record<string, string> = {
  red: 'bg-red-600/25 text-red-300',
  blue: 'bg-sky-600/25 text-sky-300',
  purple: 'bg-violet-600/25 text-violet-300',
  core: 'bg-slate-600/40 text-slate-300',
}

function Bar({ value, color }: { value: number; color: string }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
      <div className={`h-full rounded-full ${color}`} style={{ width: `${Math.max(2, Math.min(100, value))}%` }} />
    </div>
  )
}

function ResourcesCard() {
  const [status, setStatus] = useState<ResourcesStatus | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try { setStatus(await api<ResourcesStatus>('/resources/status')); setError('') }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => {
    load()
    const timer = window.setInterval(load, 5000)
    return () => window.clearInterval(timer)
  }, [load])

  if (!status) return <div className="card text-slate-400">{error || 'Chargement des ressources…'}</div>
  const ramUsed = 100 - Math.round((status.ram.available_mb / status.ram.total_mb) * 100)
  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Cpu className="h-4 w-4 text-sky-400" /> Gestionnaire de ressources</h2>
        <div className="flex items-center gap-2">
          <span className="rounded bg-sky-600/20 px-2 py-0.5 text-[10px] font-bold uppercase text-sky-300">profil {status.profile}</span>
          <StatusBadge value={status.status === 'ok' ? 'ok' : status.status === 'warn' ? 'potential' : 'failed'} />
        </div>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs"><span className="flex items-center gap-1.5 text-slate-400"><MemoryStick className="h-3.5 w-3.5" /> RAM système</span><span className="text-slate-300">{ramUsed}% utilisée · {status.ram.available_mb} Mo libres</span></div>
          <Bar value={ramUsed} color={ramUsed > 85 ? 'bg-red-500' : ramUsed > 65 ? 'bg-amber-500' : 'bg-emerald-500'} />
          <div className="text-[10px] text-slate-500">Total {status.ram.total_mb} Mo · seuil minimal libre {status.ram.min_free_required_mb} Mo</div>
        </div>
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs"><span className="flex items-center gap-1.5 text-slate-400"><HardDrive className="h-3.5 w-3.5" /> Disque</span><span className="text-slate-300">{status.disk.used_percent}% · {status.disk.free_gb} Go libres</span></div>
          <Bar value={status.disk.used_percent} color={status.disk.used_percent > 90 ? 'bg-red-500' : 'bg-sky-500'} />
          <div className="text-[10px] text-slate-500">Total {status.disk.total_gb} Go</div>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-2 border-t border-slate-800 pt-2 text-[11px] md:grid-cols-4">
        <div><div className="text-slate-500">Processus (RSS)</div><div className="font-semibold text-slate-200">{status.process.rss_mb} Mo</div></div>
        <div><div className="text-slate-500">Threads</div><div className="font-semibold text-slate-200">{status.process.threads}</div></div>
        <div><div className="text-slate-500">Outils actifs</div><div className="font-semibold text-slate-200">{status.concurrency.active_tools}/{status.concurrency.limit}</div></div>
        <div><div className="text-slate-500">CPU</div><div className="font-semibold text-slate-200">{status.cpu.percent}% · {status.cpu.cores} cœurs</div></div>
      </div>
      <p className="text-[11px] text-slate-400">{status.recommendation}</p>
      <p className="text-[10px] text-slate-500">Profils : {Object.entries(status.profiles).map(([name, p]) => `${name} (${p.max_concurrent_tools} outil(s), ${p.min_free_ram_mb} Mo libres min)`).join(' · ')}</p>
    </div>
  )
}

export default function ToolsManager({ onOpenTerminal }: { onOpenTerminal?: (command: string) => void }) {
  const [catalog, setCatalog] = useState<ToolCatalog | null>(null)
  const [team, setTeam] = useState('all')
  const [onlyAvailable, setOnlyAvailable] = useState(false)
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')
  const [compat, setCompat] = useState<any>(null)

  const load = useCallback(async () => {
    try { setCatalog(await api<ToolCatalog>('/kali-tools')); setError('') }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function toggle(tool: ToolFiche) {
    setError(''); setNotice('')
    try {
      const res = await patch(`/tools/${tool.tool_id}/enabled`, { enabled: !tool.enabled })
      setNotice(`${tool.tool_id} ${res.enabled ? 'activé' : 'désactivé'} (journalisé).`)
      await load()
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
  }

  const tools = useMemo(() => {
    if (!catalog) return []
    return catalog.tools.filter(t =>
      (team === 'all' || t.team === team) &&
      (!onlyAvailable || t.available) &&
      (search === '' || t.tool_id.toLowerCase().includes(search.toLowerCase()) || t.capabilities.some(c => c.includes(search.toLowerCase()))),
    )
  }, [catalog, team, onlyAvailable, search])

  return (
    <div className="space-y-6">
      <ResourcesCard />
      <DetectionCard onOpenTerminal={onOpenTerminal} />
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Wrench className="h-4 w-4 text-sky-400" /> Kali Tool Manager</h2>
          {catalog && (
            <div className="flex flex-wrap gap-1.5 text-[10px]">
              <span className="badge bg-slate-700/40 text-slate-300">{catalog.counts.total} fiches</span>
              <span className="badge bg-emerald-600/20 text-emerald-300">{catalog.counts.available} disponibles</span>
              <span className="badge bg-sky-600/20 text-sky-300">{catalog.counts.enabled} activés</span>
            </div>
          )}
        </div>
        <p className="text-xs text-slate-400">{catalog?.note || 'Détection réelle des outils sur cet hôte.'}</p>
        {compat && (
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2 text-[11px]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-200">Compatibilité · {compat.tool_id}</span>
              <span className="flex items-center gap-2">
                <StatusBadge value={compat.status === 'AVAILABLE' ? 'ok' : compat.status === 'DISABLED' ? 'potential' : 'failed'} />
                <span className="text-slate-400">{compat.status}</span>
                <button className="btn-ghost text-[10px]" onClick={() => setCompat(null)}>Fermer</button>
              </span>
            </div>
            <div className="mt-1 text-slate-400">{compat.reason}</div>
            <div className="mt-1 grid grid-cols-1 gap-0.5 md:grid-cols-2">
              {compat.checks.map((c: any, i: number) => (
                <div key={i} className={c.ok ? 'text-emerald-300' : 'text-red-300'}>• {c.check} : {c.detail}</div>
              ))}
            </div>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-ghost text-[11px]" disabled={!!busy} onClick={async () => {
            setBusy('health')
            try {
              const res = await post('/kali-tools/health-check-all', {})
              setNotice(`Santé contrôlée : ${res.checked} outils (${Object.entries(res.by_status).map(([k, v]) => `${k}=${v}`).join(', ')}).`)
              await load()
            } catch (e: any) { setError(e.message) } finally { setBusy('') }
          }}>{busy === 'health' ? '…' : 'Contrôler la santé'}</button>
          <select className="input max-w-[160px]" value={team} onChange={e => setTeam(e.target.value)}>
            <option value="all">Toutes les équipes</option>
            <option value="red">Red Team</option>
            <option value="blue">Blue Team</option>
            <option value="core">Core</option>
          </select>
          <input className="input max-w-[220px]" placeholder="Rechercher un outil ou une capacité…" value={search} onChange={e => setSearch(e.target.value)} />
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input type="checkbox" checked={onlyAvailable} onChange={e => setOnlyAvailable(e.target.checked)} /> Disponibles uniquement
          </label>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
              <tr><th className="py-2">Outil</th><th>Équipe</th><th>Catégorie</th><th>Risque</th><th>Installé</th><th>Version</th><th>Permissions</th><th>Disponible</th><th>Santé</th><th>Compat.</th><th>Activé</th><th>Modes</th></tr>
            </thead>
            <tbody>
              {tools.map(t => (
                <tr key={t.tool_id} className="border-b border-slate-800/60">
                  <td className="py-2">
                    <div className="font-mono text-sky-300">{t.tool_id}</div>
                    <div className="text-[10px] text-slate-500">{t.executable}{t.capabilities.length > 0 ? ` · ${t.capabilities.join(', ')}` : ''}</div>
                  </td>
                  <td><span className={`badge ${TEAM_COLORS[t.team] || TEAM_COLORS.core}`}>{t.team}</span></td>
                  <td className="text-slate-400">{t.category}</td>
                  <td className={t.risk_level === 'high' ? 'text-orange-300' : 'text-slate-400'}>{t.risk_level}</td>
                  <td>{t.installed ? 'oui' : <span className="text-slate-500">non</span>}</td>
                  <td className="max-w-[110px] truncate text-slate-400" title={t.version || ''}>{t.version || '—'}</td>
                  <td>{t.permissions_ok ? <span className="text-emerald-400">ok</span> : <span className="text-amber-300" title={t.reason}>insuffisantes</span>}</td>
                  <td>
                    <StatusBadge value={t.available ? 'ok' : 'failed'} />
                    {!t.available && <div className="max-w-[180px] truncate text-[10px] text-slate-500" title={t.reason}>{t.reason}</div>}
                  </td>
                  <td className="text-[10px]">
                    {(() => {
                      const health = (t as any).health
                      if (!health || health.status === 'never_checked') return <span className="text-slate-600">jamais</span>
                      return <span className={health.status === 'available' ? 'text-emerald-300' : health.status === 'incompatible' ? 'text-amber-300' : 'text-red-300'} title={health.checked_at || ''}>{health.status}</span>
                    })()}
                  </td>
                  <td>
                    <button className="btn-ghost text-[10px]" onClick={async () => {
                      setBusy(`compat-${t.tool_id}`)
                      try { setCompat(await api(`/kali-tools/${t.tool_id}/compatibility`)) }
                      catch (e: any) { setError(e.message) } finally { setBusy('') }
                    }} disabled={!!busy}>{busy === `compat-${t.tool_id}` ? '…' : 'Vérifier'}</button>
                  </td>
                  <td>
                    <button
                      onClick={() => toggle(t)}
                      className={`relative h-5 w-9 rounded-full transition ${t.enabled ? 'bg-emerald-600' : 'bg-slate-700'}`}
                      title={t.enabled ? 'Désactiver (admin)' : 'Activer (admin)'}
                    >
                      <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all ${t.enabled ? 'left-[18px]' : 'left-0.5'}`} />
                    </button>
                  </td>
                  <td className="text-[10px] text-slate-500">{t.supported_modes.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {tools.length === 0 && <Empty text="Aucun outil ne correspond aux filtres." />}
        </div>
      </div>
    </div>
  )
}
