import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, KeyRound, PlusCircle, ScanLine, Server, ShieldAlert, TerminalSquare, XCircle } from 'lucide-react'
import { api, post } from '../api'
import type { EquipmentOptions, Host, OnboardResult } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge } from './common'
import DiscoveryInventory from './DiscoveryInventory'

function StepHeader({ index, title, subtitle, status }: { index: number; title: string; subtitle: string; status?: string }) {
  const ok = status === 'ok'
  const bad = status && status !== 'ok'
  return (
    <div className="mb-2 flex items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <span className="flex h-6 w-6 items-center justify-center rounded-full bg-slate-800 text-[11px] font-bold text-sky-300">{index}</span>
        <div>
          <div className="text-sm font-semibold text-slate-200">{title}</div>
          <div className="text-[10px] text-slate-500">{subtitle}</div>
        </div>
      </div>
      {status && (
        <span className={`flex items-center gap-1 rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
          ok ? 'bg-emerald-600/20 text-emerald-300' : bad ? 'bg-red-600/20 text-red-300' : 'bg-slate-700/40 text-slate-300'
        }`}>
          {ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
          {status}
        </span>
      )}
    </div>
  )
}

export default function EquipmentOnboarding() {
  const [options, setOptions] = useState<EquipmentOptions | null>(null)
  const [hosts, setHosts] = useState<Host[]>([])
  const [target, setTarget] = useState('')
  const [vendor, setVendor] = useState('auto')
  const [username, setUsername] = useState('')
  const [port, setPort] = useState('22')
  const [configType, setConfigType] = useState('running-config')
  const [scanPorts, setScanPorts] = useState('22,23,80,443,161,445,3389,8080')
  const [result, setResult] = useState<OnboardResult | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const [o, h] = await Promise.all([api<EquipmentOptions>('/equipment/options'), api<Host[]>('/hosts')])
      setOptions(o)
      setHosts(h)
      setScanPorts(prev => prev || o.default_scan_ports)
    } catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError(''); setResult(null)
    try {
      const res = await post<OnboardResult>('/equipment/onboard', {
        target,
        vendor,
        username,
        port: Number(port),
        config_type: configType,
        scan_ports: scanPorts,
      })
      setResult(res)
      await load()
    } catch (err: any) {
      setError(`${err.code || ''} ${err.message}`.trim())
    } finally { setBusy(false) }
  }

  return (
    <div className="space-y-6">
      <DiscoveryInventory />
      <details className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <summary className="cursor-pointer select-none text-sm font-semibold text-slate-300">Ajout manuel d'un équipement (hérité, toujours fonctionnel)</summary>
        <div className="pt-4">
      <ErrorBox error={error} />

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <form onSubmit={submit} className="card space-y-3 xl:col-span-2">
          <div className="flex items-center gap-2">
            <PlusCircle className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold">Ajouter un équipement</h2>
          </div>
          <p className="text-xs text-slate-400">
            Enregistre l'équipement dans le périmètre autorisé, le scanne, récupère sa configuration en SSH (authentification par clé uniquement)
            puis propose des améliorations fondées sur les faiblesses réellement détectées.
          </p>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Adresse IP (une seule, autorisée)</label>
              <input className="input" required placeholder="192.168.1.10" value={target} onChange={e => setTarget(e.target.value)} />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Constructeur / adaptateur</label>
              <select className="input" value={vendor} onChange={e => setVendor(e.target.value)}>
                {(options?.vendors || ['auto']).map(v => <option key={v} value={v}>{v}</option>)}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Utilisateur SSH (explicite, jamais deviné)</label>
              <input className="input" required placeholder="auditor" value={username} onChange={e => setUsername(e.target.value)} />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs text-slate-400">Port SSH</label>
                <input className="input" type="number" min={1} max={65535} value={port} onChange={e => setPort(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-400">Configuration</label>
                <select className="input" value={configType} onChange={e => setConfigType(e.target.value)}>
                  <option value="running-config">running-config</option>
                  <option value="startup-config">startup-config</option>
                </select>
              </div>
            </div>
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">Ports à scanner</label>
              <input className="input" value={scanPorts} onChange={e => setScanPorts(e.target.value)} />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-[11px]">
            <KeyRound className={`h-3.5 w-3.5 ${options?.ssh_key_configured ? 'text-emerald-400' : 'text-amber-400'}`} />
            {options?.ssh_key_configured
              ? <span className="text-emerald-300">Clé SSH serveur configurée (BACKUP_SSH_KEY)</span>
              : <span className="text-amber-300">Aucune clé SSH serveur configurée : l'étape de collecte échouera honnêtement (BACKUP_SSH_KEY requis)</span>}
            <span className="text-slate-500">·</span>
            <span className="text-slate-400">Aucun mot de passe n'est saisi ni stocké dans cette interface.</span>
          </div>

          <button className="btn" disabled={busy}>{busy ? 'Connexion, scan et analyse…' : 'Connecter, scanner et analyser'}</button>
        </form>

        <div className="card">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold"><Server className="h-4 w-4 text-sky-400" /> Équipements connus</h2>
          <div className="max-h-72 space-y-2 overflow-y-auto">
            {hosts.map(h => (
              <button key={h.id} onClick={() => setTarget(h.ip)} className={`w-full rounded-lg border px-3 py-2 text-left text-xs transition ${target === h.ip ? 'border-sky-500/50 bg-sky-600/10' : 'border-slate-800 hover:border-slate-600'}`}>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sky-300">{h.ip}</span>
                  <StatusBadge value={h.status} />
                </div>
                <div className="mt-0.5 text-[10px] text-slate-500">{h.vendor || 'constructeur inconnu'} · {h.open_ports} port(s)</div>
              </button>
            ))}
            {hosts.length === 0 && <Empty text="Aucun équipement. Ajoutez le premier." />}
          </div>
        </div>
      </div>

      {result && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <div className="card">
            <StepHeader index={1} title="Inventaire" subtitle="Équipement enregistré dans le périmètre autorisé" status="ok" />
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
              <span className="font-mono text-sky-300">{result.host.ip}</span>
              <StatusBadge value={result.host.status} />
              <span className="text-slate-500">{result.host.is_new ? 'nouvel équipement' : 'équipement existant mis à jour'}</span>
            </div>
          </div>

          <div className="card">
            <StepHeader index={2} title="Scan de l'équipement" subtitle="Sonde TCP réelle ou Nmap si installé" status={result.scan?.status} />
            {result.scan?.status === 'ok' ? (
              <div className="text-xs text-slate-300">
                <div>Outil : <span className="font-mono text-sky-300">{result.scan.tool}</span> · {result.scan.services_found ?? 0} service(s) ouvert(s)</div>
                {result.scan.services && result.scan.services.length > 0 && (
                  <div className="mt-2 space-y-1">
                    {result.scan.services.map((s, i) => (
                      <div key={i} className="flex items-center justify-between rounded bg-slate-950/60 px-2 py-1">
                        <span className="font-mono text-slate-300">{s.ip}:{s.port}</span>
                        <span className="text-slate-500">{s.name || 'service'}{s.banner ? ` · ${s.banner.slice(0, 40)}` : ''}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-red-300">{result.scan?.error || 'Étape non exécutée'}</p>
            )}
          </div>

          <div className="card">
            <StepHeader index={3} title="Configuration SSH" subtitle="Collecte, chiffrement et audit des paramètres faibles" status={result.backup?.status} />
            {result.backup?.status === 'ok' ? (
              <div className="space-y-1 text-xs text-slate-300">
                <div>Adaptateur : <span className="text-sky-300">{result.backup.vendor}</span></div>
                <div>Taille : {result.backup.byte_size} octets · SHA-256 : <span className="font-mono text-[10px]">{result.backup.sha256?.slice(0, 24)}…</span></div>
                <div>Paramètres faibles détectés : <span className="font-semibold text-amber-300">{result.backup.weak_settings ?? 0}</span></div>
                {result.backup.diff && (
                  <div>Différentiel : +{result.backup.diff.added_lines} / −{result.backup.diff.removed_lines} lignes · {result.backup.diff.anomalies.length} anomalie(s)</div>
                )}
              </div>
            ) : (
              <p className="text-xs text-red-300">{result.backup?.error || 'Étape non exécutée'}</p>
            )}
          </div>

          <div className="card">
            <StepHeader index={4} title="Améliorations proposées" subtitle="Recommandations priorisées avec impact et retour arrière" status={result.improvements?.status} />
            {result.improvements?.status === 'ok' ? (
              <div className="space-y-2 text-xs">
                {result.improvements.weak_settings && result.improvements.weak_settings.length > 0 && (
                  <div className="space-y-1">
                    {result.improvements.weak_settings.map(w => (
                      <div key={w.id} className="rounded border border-slate-800 px-2 py-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="flex items-center gap-1 text-amber-300"><ShieldAlert className="h-3 w-3" />{w.title}</span>
                          <SeverityBadge value={w.severity} />
                        </div>
                        <div className="mt-1 truncate font-mono text-[10px] text-slate-500" title={w.detail}>{w.detail}</div>
                      </div>
                    ))}
                  </div>
                )}
                {result.improvements.items && result.improvements.items.length > 0 ? (
                  <div className="max-h-64 space-y-2 overflow-y-auto">
                    {result.improvements.items.map(r => (
                      <div key={r.id} className="rounded border border-slate-800 px-2 py-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-200">{r.title}</span>
                          <span className="rounded bg-sky-600/20 px-1.5 py-0.5 text-[10px] font-bold text-sky-300">{r.priority}</span>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-400">{r.solution}</p>
                        <p className="mt-1 text-[10px] text-slate-500"><TerminalSquare className="mr-1 inline h-3 w-3" />Retour arrière : {r.rollback_procedure.slice(0, 160)}…</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-slate-500">Aucune amélioration à proposer : aucun finding actif sur cet équipement.</p>
                )}
              </div>
            ) : (
              <p className="text-xs text-red-300">{result.improvements?.error || 'Étape non exécutée'}</p>
            )}
          </div>
        </div>
      )}

      <div className="card">
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold"><ScanLine className="h-4 w-4 text-sky-400" /> Rappel de fonctionnement</h2>
        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
          <li>La connexion SSH exige une clé côté serveur (<span className="font-mono">BACKUP_SSH_KEY</span>) et un utilisateur explicite ; aucun mot de passe n'est demandé ici.</li>
          <li>Le scan et la connexion SSH sont des opérations actives : elles exigent le mode <span className="font-mono">audit</span> avec <span className="font-mono">PASSIVE_ONLY=false</span> et une cible autorisée.</li>
          <li>Toute erreur est affichée telle quelle : rien n'est simulé, aucun service n'est inventé.</li>
        </ul>
      </div>
        </div>
      </details>
    </div>
  )
}
