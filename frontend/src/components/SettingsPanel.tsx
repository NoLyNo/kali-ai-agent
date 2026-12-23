import { useCallback, useEffect, useState } from 'react'
import { api, post } from '../api'
import type { Host, ToolStatus } from '../types'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

interface NetworkRow { id: string; cidr: string; name: string; active: boolean; created_by: string | null }
interface BackupRow { id: string; ip: string | null; vendor_adapter: string; protocol: string; status: string; byte_size: number; sha256: string; created_at: string }
interface ApprovalRow { id: string; action_type: string; status: string; justification: string; requested_by: string | null; created_at: string }

export default function SettingsPanel() {
  const [mode, setMode] = useState<any>(null)
  const [tools, setTools] = useState<ToolStatus[]>([])
  const [networks, setNetworks] = useState<NetworkRow[]>([])
  const [hosts, setHosts] = useState<Host[]>([])
  const [backups, setBackups] = useState<BackupRow[]>([])
  const [approvals, setApprovals] = useState<ApprovalRow[]>([])
  const [diff, setDiff] = useState<any>(null)
  const [me, setMe] = useState<any>(null)
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [mfaBusy, setMfaBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [cidr, setCidr] = useState('')
  const [hostId, setHostId] = useState('')
  const [vendor, setVendor] = useState('cisco_ios')
  const [protocol, setProtocol] = useState('local')
  const [seedFile, setSeedFile] = useState('')

  const load = useCallback(async () => {
    try {
      const [m, t, n, h, b, a, u] = await Promise.all([
        api('/system/mode'), api<{ tools: ToolStatus[] }>('/system/tools'),
        api<NetworkRow[]>('/networks'), api<Host[]>('/hosts'),
        api<BackupRow[]>('/backups'), api<ApprovalRow[]>('/approvals'),
        api('/auth/me'),
      ])
      setMode(m); setTools(t.tools); setNetworks(n); setHosts(h); setBackups(b); setApprovals(a); setMe(u)
      if (!hostId && h.length) setHostId(h[0].id)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [hostId])
  useEffect(() => { load() }, [load])

  async function startMfaSetup() {
    setMfaBusy('setup'); setError(''); setNotice('')
    try { setMfaSetup(await post('/auth/mfa/setup', {})); setNotice('Secret généré : ajoutez-le dans votre application puis activez avec un code.') }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setMfaBusy('') }
  }

  async function enableMfa() {
    setMfaBusy('enable'); setError(''); setNotice('')
    try { await post('/auth/mfa/enable', { code: mfaCode }); setMfaSetup(null); setMfaCode(''); setNotice('MFA activée : la prochaine connexion demandera un code.'); await load() }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setMfaBusy('') }
  }

  async function disableMfa() {
    setMfaBusy('disable'); setError(''); setNotice('')
    try { await post('/auth/mfa/disable', { code: mfaCode }); setMfaCode(''); setNotice('MFA désactivée.'); await load() }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setMfaBusy('') }
  }

  async function action(fn: () => Promise<any>, message: string) {
    setError(''); setNotice('')
    try { const res = await fn(); setNotice(message + (res ? ` (${JSON.stringify(res).slice(0, 220)})` : '')); await load() }
    catch (e: any) { setError(`${e.code}: ${e.message}`) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-3 text-xs text-emerald-200">{notice}</div>}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card">
          <h2 className="mb-3 text-sm font-semibold">Politique de sécurité active</h2>
          {mode && <pre className="max-h-56 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-300">{JSON.stringify(mode, null, 2)}</pre>}
        </div>
        <div className="card">
          <h2 className="mb-3 text-sm font-semibold">Plages autorisées</h2>
          <div className="flex gap-2">
            <input className="input" placeholder="192.168.1.0/24" value={cidr} onChange={e => setCidr(e.target.value)} />
            <button className="btn" onClick={() => action(() => post('/networks', { cidr, name: 'Périmètre autorisé' }), 'Plage ajoutée')}>Ajouter</button>
          </div>
          <div className="mt-3 space-y-2">
            {networks.map(n => (
              <div key={n.id} className="flex items-center justify-between rounded border border-slate-800 px-3 py-2 text-xs">
                <span className="font-mono text-sky-300">{n.cidr}</span>
                <span className="text-slate-400">{n.name || '—'}</span>
                <button className="text-red-400 hover:underline" onClick={() => action(() => api(`/networks/${n.id}`, { method: 'DELETE' }), 'Plage révoquée')}>Révoquer</button>
              </div>
            ))}
            {networks.length === 0 && <Empty text="Aucune plage supplémentaire dans la base (AUTHORIZED_NETWORKS s'applique toujours)." />}
          </div>
        </div>
      </div>

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">Authentification à deux facteurs (MFA / TOTP)</h2>
          <span className={`badge ${me?.mfa_enabled ? 'bg-emerald-600/25 text-emerald-300' : 'bg-slate-700/40 text-slate-300'}`}>
            {me?.mfa_enabled ? 'activée' : 'désactivée'}
          </span>
        </div>
        {!me?.mfa_enabled ? (
          <>
            <p className="text-xs text-slate-400">
              Une fois activée, la connexion exigera un code à 6 chiffres en plus du mot de passe.
              Le secret est chiffré en base et n'est affiché qu'une seule fois.
            </p>
            {!mfaSetup ? (
              <button className="btn" disabled={mfaBusy === 'setup'} onClick={startMfaSetup}>Configurer le MFA</button>
            ) : (
              <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
                <div className="text-slate-400">Ajoutez ce secret dans votre application d'authentification :</div>
                <div className="break-all font-mono text-sm text-sky-300">{mfaSetup.secret}</div>
                <div className="break-all font-mono text-[10px] text-slate-500">{mfaSetup.otpauth_uri}</div>
                <div className="flex gap-2">
                  <input className="input tracking-[0.3em]" maxLength={6} inputMode="numeric" placeholder="123456" value={mfaCode} onChange={e => setMfaCode(e.target.value.replace(/\D/g, ''))} />
                  <button className="btn" disabled={mfaCode.length !== 6 || mfaBusy === 'enable'} onClick={enableMfa}>Activer</button>
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Code actuel (pour désactiver)</label>
              <input className="input tracking-[0.3em]" maxLength={6} inputMode="numeric" placeholder="123456" value={mfaCode} onChange={e => setMfaCode(e.target.value.replace(/\D/g, ''))} />
            </div>
            <button className="btn-ghost" disabled={mfaCode.length !== 6 || mfaBusy === 'disable'} onClick={disableMfa}>Désactiver le MFA</button>
          </div>
        )}
      </div>

      <div className="card">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold">Disponibilité réelle des outils ({tools.filter(t => t.available).length}/{tools.length})</h2>
          <button className="btn-ghost" onClick={load}>Actualiser</button>
        </div>
        <div className="max-h-72 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 border-b border-slate-800 text-slate-400">
              <tr><th className="py-2">Outil</th><th>Catégorie</th><th>Binaire</th><th>Installé</th><th>Version</th><th>Disponible</th><th>Raison</th></tr>
            </thead>
            <tbody>
              {tools.map(t => (
                <tr key={t.name} className="border-b border-slate-800/60">
                  <td className="py-2 font-mono text-sky-300">{t.name}</td>
                  <td>{t.category}</td>
                  <td className="font-mono text-slate-400">{t.binary}</td>
                  <td>{t.installed ? 'oui' : 'non'}</td>
                  <td>{t.version || '—'}</td>
                  <td><StatusBadge value={t.available ? 'ok' : 'failed'} /></td>
                  <td className="max-w-xs truncate text-slate-400" title={t.reason}>{t.reason || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card space-y-3">
        <h2 className="text-sm font-semibold">Sauvegardes de configuration (chiffrement Fernet + SHA-256)</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Équipement</label>
            <select className="input" value={hostId} onChange={e => setHostId(e.target.value)}>
              {hosts.map(h => <option key={h.id} value={h.id}>{h.ip}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Adaptateur constructeur</label>
            <select className="input" value={vendor} onChange={e => setVendor(e.target.value)}>
              {['auto', 'cisco_ios', 'cisco_asa', 'juniper_junos', 'mikrotik_routeros', 'fortinet_fortios', 'hp_procurve', 'linux_openssh', 'generic'].map(v => <option key={v}>{v}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Protocole</label>
            <select className="input" value={protocol} onChange={e => setProtocol(e.target.value)}>
              <option value="local">Fichier local (backups/seeds)</option>
              <option value="ssh">SSH (clé configurée)</option>
              <option value="snmp">SNMP</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Nom du fichier seed (protocole local)</label>
            <input className="input" value={seedFile} onChange={e => setSeedFile(e.target.value)} placeholder="running.conf" />
          </div>
        </div>
        <button className="btn" disabled={!hostId} onClick={() => action(
          () => post('/backups', { host_id: hostId, vendor, protocol, filename: protocol === 'local' ? seedFile : undefined }),
          'Collecte terminée',
        )}>Collecter et chiffrer la configuration</button>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr><th className="py-2">Date</th><th>IP</th><th>Adaptateur</th><th>Protocole</th><th>Taille</th><th>SHA-256</th><th>Statut</th><th>Diff</th><th>Restauration</th></tr>
            </thead>
            <tbody>
              {backups.map(b => (
                <tr key={b.id} className="border-b border-slate-800/60">
                  <td className="py-2">{fmtDate(b.created_at)}</td>
                  <td className="font-mono text-sky-300">{b.ip || '—'}</td>
                  <td>{b.vendor_adapter}</td>
                  <td>{b.protocol}</td>
                  <td>{b.byte_size}</td>
                  <td className="font-mono text-slate-400">{b.sha256.slice(0, 12)}…</td>
                  <td><StatusBadge value={b.status} /></td>
                  <td><button className="btn-ghost" onClick={() => api(`/backups/${b.id}/diff`).then(setDiff).catch(e => setError(e.message))}>Voir</button></td>
                  <td><button className="btn-ghost" onClick={() => action(
                    () => post(`/backups/${b.id}/restore`, { justification: 'Restauration manuelle validée par l’administrateur' }),
                    'Demande d’approbation créée',
                  )}>Demander</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          {backups.length === 0 && <Empty text="Aucune sauvegarde collectée." />}
        </div>
        {diff && <pre className="max-h-48 overflow-auto rounded bg-slate-950 p-3 text-xs text-emerald-300">{JSON.stringify(diff, null, 2)}</pre>}
      </div>

      <div className="card">
        <h2 className="mb-3 text-sm font-semibold">Approbations humaines ({approvals.length})</h2>
        <div className="space-y-2">
          {approvals.map(a => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 px-3 py-2 text-xs">
              <div><span className="font-mono text-sky-300">{a.action_type}</span> · {a.justification}</div>
              <div className="flex items-center gap-2">
                <StatusBadge value={a.status} />
                {a.status === 'pending' && (
                  <>
                    <button className="btn-ghost" onClick={() => action(() => post(`/approvals/${a.id}/decide`, { decision: 'approve', justification: 'Approuvé par administrateur' }), 'Approuvé')}>Approuver</button>
                    <button className="btn-ghost" onClick={() => action(() => post(`/approvals/${a.id}/decide`, { decision: 'reject', justification: 'Rejeté par administrateur' }), 'Rejeté')}>Rejeter</button>
                  </>
                )}
              </div>
            </div>
          ))}
          {approvals.length === 0 && <Empty text="Aucune demande d'approbation." />}
        </div>
      </div>
    </div>
  )
}
