import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Plug, Trash2 } from 'lucide-react'
import { api, post } from '../api'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

interface CredentialRow { id: string; name: string; kind: string; created_by: string | null; created_at: string }
interface ConnectionRow { id: string; protocol: string; config: Record<string, any>; credential_ref: string | null; status: string; last_test_at: string | null; last_error: string }

const PROTOCOLS = [
  { id: 'ssh', label: 'SSH', kind: 'ssh_key', needsPassword: false },
  { id: 'snmp_v3', label: 'SNMPv3', kind: 'snmp_v3', needsPassword: true },
  { id: 'https_rest', label: 'HTTPS / REST', kind: 'https_token', needsPassword: true },
  { id: 'winrm', label: 'WinRM', kind: 'winrm_password', needsPassword: true },
]

const EMPTY_FIELDS = { username: '', port: '', base_url: '', info_path: '', verify_tls: true, auth_password: '', priv_password: '', auth_protocol: 'SHA', priv_protocol: 'AES', security_level: 'authPriv', token: '', password: '', domain: '', private_key_path: '' }

export default function DeviceConnectionPanel({ hostId }: { hostId: string }) {
  const [protocol, setProtocol] = useState('ssh')
  const [fields, setFields] = useState({ ...EMPTY_FIELDS })
  const [useExisting, setUseExisting] = useState(false)
  const [credentialId, setCredentialId] = useState('')
  const [credentials, setCredentials] = useState<CredentialRow[]>([])
  const [connections, setConnections] = useState<ConnectionRow[]>([])
  const [testResult, setTestResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')

  const spec = PROTOCOLS.find(p => p.id === protocol)!

  const load = useCallback(async () => {
    try {
      const [conns, creds] = await Promise.all([api<ConnectionRow[]>(`/equipment/${hostId}/connections`), api<CredentialRow[]>('/equipment/credentials')])
      setConnections(conns)
      setCredentials(creds)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [hostId])
  useEffect(() => { load() }, [load])

  const set = (patch: Partial<typeof EMPTY_FIELDS>) => setFields(prev => ({ ...prev, ...patch }))
  const matchingCredentials = credentials.filter(c => c.kind === spec.kind)

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { const res = await fn(); setNotice(message); await load(); return res }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function createProfile() {
    const config: Record<string, any> = {}
    const payload: Record<string, any> = {}
    if (protocol === 'ssh') {
      if (fields.username) config.username = fields.username
      if (fields.port) config.port = Number(fields.port)
      if (fields.private_key_path) payload.private_key_path = fields.private_key_path
    } else if (protocol === 'snmp_v3') {
      if (fields.port) config.port = Number(fields.port)
      payload.username = fields.username
      payload.auth_password = fields.auth_password
      payload.auth_protocol = fields.auth_protocol
      payload.security_level = fields.security_level
      if (fields.priv_password) { payload.priv_password = fields.priv_password; payload.priv_protocol = fields.priv_protocol }
    } else if (protocol === 'https_rest') {
      if (fields.base_url) config.base_url = fields.base_url
      if (fields.info_path) config.info_path = fields.info_path
      config.verify_tls = fields.verify_tls
      if (fields.token) payload.token = fields.token
    } else if (protocol === 'winrm') {
      if (fields.username) config.username = fields.username
      if (fields.port) config.port = Number(fields.port)
      if (fields.domain) config.domain = fields.domain
      payload.username = fields.username
      payload.password = fields.password
      if (fields.domain) payload.domain = fields.domain
    }
    const body: Record<string, any> = { protocol, config }
    if (useExisting && credentialId) {
      body.credential_id = credentialId
    } else if (Object.values(payload).some(v => v !== '' && v !== undefined)) {
      body.credential = { name: `${protocol}-${Date.now()}`, kind: spec.kind, payload }
    }
    await act('create', () => post(`/equipment/${hostId}/connections`, body), 'Profil de connexion créé.')
    setFields({ ...EMPTY_FIELDS })
  }

  async function test(connection: ConnectionRow) {
    const result = await act(`test-${connection.id}`, () => post(`/equipment/${hostId}/connections/${connection.id}/test`, {}), 'Test de connexion exécuté.')
    if (result) setTestResult(result)
  }

  async function remove(connection: ConnectionRow) {
    await act(`del-${connection.id}`, () => api(`/equipment/${hostId}/connections/${connection.id}`, { method: 'DELETE' }), 'Profil supprimé.')
  }

  return (
    <div className="mt-3 space-y-3 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
      <h4 className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400"><Plug className="h-3.5 w-3.5 text-sky-400" /> Connexion de gestion</h4>
      <ErrorBox error={error} />
      {notice && <div className="rounded border border-emerald-500/40 bg-emerald-950/40 px-2 py-1 text-[11px] text-emerald-200">{notice}</div>}

      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
        <div>
          <label className="mb-1 block text-[10px] text-slate-400">Protocole</label>
          <select className="input text-xs" value={protocol} onChange={e => { setProtocol(e.target.value); setUseExisting(false); setCredentialId('') }}>
            {PROTOCOLS.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-[10px] text-slate-400">Identifiant existant ({spec.kind})</label>
          <select className="input text-xs" value={useExisting ? credentialId : ''} onChange={e => { setUseExisting(Boolean(e.target.value)); setCredentialId(e.target.value) }}>
            <option value="">Saisir de nouveaux identifiants</option>
            {matchingCredentials.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        </div>

        {!useExisting && protocol === 'ssh' && (
          <>
            <input className="input text-xs" placeholder="utilisateur SSH explicite" value={fields.username} onChange={e => set({ username: e.target.value })} />
            <input className="input text-xs" placeholder="port (22)" value={fields.port} onChange={e => set({ port: e.target.value })} />
            <input className="input text-xs md:col-span-2" placeholder="chemin de la clé privée (optionnel, sinon BACKUP_SSH_KEY)" value={fields.private_key_path} onChange={e => set({ private_key_path: e.target.value })} />
          </>
        )}
        {!useExisting && protocol === 'snmp_v3' && (
          <>
            <input className="input text-xs" placeholder="utilisateur SNMPv3" value={fields.username} onChange={e => set({ username: e.target.value })} />
            <input className="input text-xs" placeholder="port (161)" value={fields.port} onChange={e => set({ port: e.target.value })} />
            <input className="input text-xs" type="password" autoComplete="new-password" placeholder="mot de passe d'authentification" value={fields.auth_password} onChange={e => set({ auth_password: e.target.value })} />
            <input className="input text-xs" type="password" autoComplete="new-password" placeholder="mot de passe de confidentialité (authPriv)" value={fields.priv_password} onChange={e => set({ priv_password: e.target.value })} />
            <select className="input text-xs" value={fields.security_level} onChange={e => set({ security_level: e.target.value })}>
              <option value="authPriv">authPriv (recommandé)</option><option value="authNoPriv">authNoPriv</option>
            </select>
          </>
        )}
        {!useExisting && protocol === 'https_rest' && (
          <>
            <input className="input text-xs md:col-span-2" placeholder="https://hôte:port" value={fields.base_url} onChange={e => set({ base_url: e.target.value })} />
            <input className="input text-xs" placeholder="chemin d'info (/api/system)" value={fields.info_path} onChange={e => set({ info_path: e.target.value })} />
            <input className="input text-xs" type="password" autoComplete="new-password" placeholder="jeton Bearer" value={fields.token} onChange={e => set({ token: e.target.value })} />
            <label className="flex items-center gap-2 text-[11px] text-slate-400 md:col-span-2">
              <input type="checkbox" checked={fields.verify_tls} onChange={e => set({ verify_tls: e.target.checked })} /> Vérifier le certificat TLS (fortement recommandé)
            </label>
          </>
        )}
        {!useExisting && protocol === 'winrm' && (
          <>
            <input className="input text-xs" placeholder="compte WinRM" value={fields.username} onChange={e => set({ username: e.target.value })} />
            <input className="input text-xs" type="password" autoComplete="new-password" placeholder="mot de passe" value={fields.password} onChange={e => set({ password: e.target.value })} />
            <input className="input text-xs" placeholder="domaine (optionnel)" value={fields.domain} onChange={e => set({ domain: e.target.value })} />
            <input className="input text-xs" placeholder="port (5986)" value={fields.port} onChange={e => set({ port: e.target.value })} />
          </>
        )}
      </div>
      <div className="flex items-center gap-2">
        <button className="btn flex items-center gap-1 text-xs" onClick={createProfile} disabled={!!busy}><KeyRound className="h-3 w-3" /> Créer le profil</button>
        <span className="text-[10px] text-slate-500">Les secrets sont chiffrés côté serveur et jamais réaffichés. Un port qui répond ne prouve pas une authentification.</span>
      </div>

      <div className="space-y-1.5">
        {connections.map(c => (
          <div key={c.id} className="rounded border border-slate-800 px-2 py-1.5 text-[11px]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-200">{c.protocol} <span className="text-[9px] text-slate-500">{Object.entries(c.config || {}).map(([k, v]) => `${k}=${String(v)}`).join(' · ')}</span></span>
              <span className="flex items-center gap-2">
                <StatusBadge value={c.status === 'reachable' ? 'ok' : c.status === 'failed' ? 'failed' : 'unverified'} />
                <span className="text-[9px] text-slate-500">{c.status}{c.last_test_at ? ` · ${fmtDate(c.last_test_at)}` : ''}</span>
                <button className="btn-ghost text-[10px]" onClick={() => test(c)} disabled={!!busy}>Tester</button>
                <button className="btn-ghost text-[10px] text-red-300" onClick={() => remove(c)} disabled={!!busy}><Trash2 className="h-3 w-3" /></button>
              </span>
            </div>
            {c.last_error && <div className="mt-0.5 text-[10px] text-red-300">{c.last_error}</div>}
          </div>
        ))}
        {connections.length === 0 && <Empty text="Aucun profil de connexion pour cet équipement." />}
      </div>

      {testResult && (
        <div className="rounded border border-slate-800 bg-slate-950/60 p-2 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge value={testResult.result?.status === 'reachable' ? 'ok' : testResult.result?.status === 'failed' ? 'failed' : 'unverified'} />
            <span className="text-slate-300">{testResult.protocol} · gestion : <b className="text-sky-300">{testResult.management_status}</b></span>
          </div>
          <div className="mt-1 text-slate-400">{testResult.result?.reason}</div>
          {testResult.result?.oids && <div className="mt-1 font-mono text-[10px] text-slate-500">{Object.entries(testResult.result.oids).map(([k, v]) => `${k}=${String(v).slice(0, 60)}`).join(' · ')}</div>}
          <div className="mt-1 text-[9px] text-slate-600">{testResult.note}</div>
        </div>
      )}
    </div>
  )
}
