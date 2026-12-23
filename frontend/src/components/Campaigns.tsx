import { useCallback, useEffect, useState } from 'react'
import { CircleStop, Flag, Play, Send, ShieldCheck } from 'lucide-react'
import { api, post } from '../api'
import type { Campaign, CampaignRunnerStatus, ToolCatalog } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'

const APPROVAL_MAP: Record<string, string> = { pending: 'potential', approved: 'ok', rejected: 'failed' }
const EXECUTION_MAP: Record<string, string> = { draft: 'unverified', running: 'potential', completed: 'ok', stopped: 'denied', failed: 'failed', suspended: 'denied' }

function Chip({ label, value, map }: { label: string; value: string; map: Record<string, string> }) {
  return (
    <span className="flex items-center gap-1 text-[10px] text-slate-500">
      {label} <StatusBadge value={map[value] || value} />
    </span>
  )
}

export default function Campaigns() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([])
  const [runner, setRunner] = useState<CampaignRunnerStatus | null>(null)
  const [tools, setTools] = useState<ToolCatalog | null>(null)
  const [selected, setSelected] = useState<Campaign | null>(null)

  const [name, setName] = useState('')
  const [objective, setObjective] = useState('')
  const [target, setTarget] = useState('127.0.0.1')
  const [level, setLevel] = useState('R1')
  const [risk, setRisk] = useState('low')
  const [allowed, setAllowed] = useState<string[]>([])

  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    try {
      const [c, r, t] = await Promise.all([
        api<Campaign[]>('/campaigns'),
        api<CampaignRunnerStatus>('/campaigns/status'),
        api<ToolCatalog>('/tools/catalog'),
      ])
      setCampaigns(c); setRunner(r); setTools(t)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])

  useEffect(() => {
    load()
    const timer = window.setInterval(load, 4000)
    return () => window.clearInterval(timer)
  }, [load])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { await fn(); setNotice(message); await load() }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function create(e: React.FormEvent) {
    e.preventDefault()
    await act('create', () => post('/campaigns', { name, objective, target, level, allowed_tools: allowed, risk_level: risk }), 'Campagne créée (approbation requise avant exécution).')
    setName(''); setObjective(''); setAllowed([])
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      {runner?.running && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/40 bg-sky-950/40 px-4 py-3">
          <div className="flex items-center gap-2 text-sm text-sky-200">
            <span className="h-2 w-2 animate-pulse rounded-full bg-sky-400" />
            Campagne en cours <span className="font-mono text-xs text-sky-300">{runner.campaign_id}</span>
            {runner.stop_requested && <span className="text-amber-300">· arrêt demandé</span>}
          </div>
          <button
            className="flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-50"
            disabled={!!busy || runner.stop_requested}
            onClick={() => runner.campaign_id && act('stop', () => post(`/campaigns/${runner.campaign_id}/stop`, {}), 'Arrêt demandé (coopératif, fin d’étape).')}
          >
            <CircleStop className="h-4 w-4" /> Arrêter la campagne
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <form onSubmit={create} className="card space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Flag className="h-4 w-4 text-red-400" /> Nouvelle campagne Red Team</h2>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Nom</label>
            <input className="input" required minLength={3} value={name} onChange={e => setName(e.target.value)} placeholder="Audit du laboratoire" />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Objectif</label>
            <textarea className="input" rows={2} value={objective} onChange={e => setObjective(e.target.value)} placeholder="Vérifier l'exposition du serveur de test" />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Cible autorisée</label>
              <input className="input" required value={target} onChange={e => setTarget(e.target.value)} />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Niveau</label>
              <select className="input" value={level} onChange={e => setLevel(e.target.value)}>
                <option value="R1">R1 · Reconnaissance</option>
                <option value="R2">R2 · Security assessment</option>
                <option value="R3" disabled>R3 · Exploitation (laboratoire requis)</option>
                <option value="R4" disabled>R4 · Post-exploitation (non implémenté)</option>
              </select>
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Niveau de risque</label>
            <select className="input" value={risk} onChange={e => setRisk(e.target.value)}>
              <option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Outils autorisés ({allowed.length})</label>
            <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-slate-800 p-2">
              {(tools?.tools || []).map(t => (
                <label key={t.tool_id} className={`flex items-center gap-2 text-[11px] ${t.available ? 'text-slate-300' : 'text-slate-600'}`}>
                  <input
                    type="checkbox"
                    checked={allowed.includes(t.tool_id)}
                    onChange={e => setAllowed(prev => e.target.checked ? [...prev, t.tool_id] : prev.filter(x => x !== t.tool_id))}
                  />
                  <span className="font-mono">{t.tool_id}</span>
                  <span className="ml-auto text-[9px] uppercase text-slate-500">{t.team}</span>
                </label>
              ))}
            </div>
          </div>
          <button className="btn w-full" disabled={!!busy}>{busy === 'create' ? 'Création…' : 'Créer la campagne'}</button>
          <p className="text-[10px] text-slate-500">Aucune exécution sans approbation humaine ; une campagne à risque élevé ne peut pas être approuvée par son propre auteur.</p>
        </form>

        <div className="space-y-4 xl:col-span-2">
          {campaigns.length === 0 && <div className="card"><Empty text="Aucune campagne. Créez-en une à gauche." /></div>}
          {campaigns.map(c => (
            <div key={c.id} className="card space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Flag className="h-3.5 w-3.5 text-red-400" />{c.name}</div>
                  <div className="text-[10px] text-slate-500">{c.level} · cible <span className="font-mono">{c.authorized_scope}</span> · propriétaire {c.owner_id} · {fmtDate(c.created_at)}</div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Chip label="Approbation" value={c.approval_status} map={APPROVAL_MAP} />
                  <Chip label="Exécution" value={c.execution_status} map={EXECUTION_MAP} />
                  <SeverityBadge value={c.risk_level === 'critical' ? 'critical' : c.risk_level === 'high' ? 'high' : c.risk_level === 'medium' ? 'medium' : 'low'} />
                </div>
              </div>
              {c.objective && <p className="text-xs text-slate-400">{c.objective}</p>}
              <div className="flex flex-wrap gap-2">
                {c.approval_status === 'pending' && c.execution_status === 'draft' && (
                  <button className="btn-ghost flex items-center gap-1" disabled={!!busy} onClick={() => act('submit', () => post(`/campaigns/${c.id}/submit`, {}), 'Campagne soumise à approbation.')}><Send className="h-3.5 w-3.5" /> Soumettre</button>
                )}
                {c.approval_status === 'pending' && (
                  <>
                    <button className="btn-ghost flex items-center gap-1" disabled={!!busy} onClick={() => act('approve', () => post(`/campaigns/${c.id}/decision`, { decision: 'approve', justification: 'Approbation administrateur' }), 'Campagne approuvée.')}><ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Approuver</button>
                    <button className="btn-ghost flex items-center gap-1" disabled={!!busy} onClick={() => act('reject', () => post(`/campaigns/${c.id}/decision`, { decision: 'reject', justification: 'Rejet administrateur' }), 'Campagne rejetée.')}>Rejeter</button>
                  </>
                )}
                {c.approval_status === 'approved' && c.execution_status !== 'running' && (
                  <button className="btn-ghost flex items-center gap-1" disabled={!!busy || !!runner?.running} onClick={() => act('start', () => post(`/campaigns/${c.id}/start`, {}), 'Campagne démarrée.')}><Play className="h-3.5 w-3.5" /> Démarrer</button>
                )}
                {c.execution_status === 'running' && (
                  <button className="btn-ghost flex items-center gap-1 text-red-300" disabled={!!busy} onClick={() => act('stop', () => post(`/campaigns/${c.id}/stop`, {}), 'Arrêt demandé.')}><CircleStop className="h-3.5 w-3.5" /> Arrêter</button>
                )}
                {Object.keys(c.results || {}).length > 0 && (
                  <button className="btn-ghost" onClick={() => setSelected(selected?.id === c.id ? null : c)}>{selected?.id === c.id ? 'Masquer' : 'Voir résultats'}</button>
                )}
                <button className="btn-ghost" disabled={!!busy} onClick={() => act('report', () => post(`/campaigns/${c.id}/report`, {}), 'Rapport généré.')}>Rapport</button>
                {c.report_id && <span className="text-[10px] text-slate-500">rapport {c.report_id.slice(0, 8)}</span>}
              </div>
              {selected?.id === c.id && (
                <pre className="max-h-64 overflow-auto rounded bg-slate-950 p-3 text-[10px] text-slate-300">{JSON.stringify(c.results, null, 2)}</pre>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
