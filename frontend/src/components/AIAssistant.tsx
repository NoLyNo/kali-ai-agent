import { useCallback, useEffect, useState } from 'react'
import { Bot, Download, History, Plus, Send, Square, User } from 'lucide-react'
import { api, getToken, post } from '../api'
import type { Section } from '../types'
import { Empty, ErrorBox, StatusBadge } from './common'

interface ProviderInfo {
  name: string
  kind: string
  model: string
  base_url: string
  configured: boolean
  source: string
  requires_network: boolean
  api_key_url?: string
}

interface Draft { api_key: string; model: string; base_url: string }

interface ChatMessage {
  role: 'user' | 'assistant'
  text: string
  at: string
  sources?: string[]
  provider?: string
  intent?: string
  confidence?: number
  reasoning?: any
  format?: string
  planPreview?: any
  missionId?: string | null
  missionStatus?: string | null
}

const EMPTY_DRAFT: Draft = { api_key: '', model: '', base_url: '' }

const MODES: Array<{ value: string; label: string }> = [
  { value: 'general', label: 'Général' },
  { value: 'network_admin', label: 'Administration réseau' },
  { value: 'security_analyst', label: 'Analyste sécurité' },
  { value: 'soc_analyst', label: 'Analyste SOC' },
  { value: 'red_team', label: 'Red Team' },
  { value: 'blue_team', label: 'Blue Team' },
  { value: 'purple_team', label: 'Purple Team' },
  { value: 'expert', label: 'Expert' },
]

function nowIso(): string {
  return new Date().toISOString()
}

export default function AIAssistant({ onNavigate }: { onNavigate?: (section: Section) => void }) {
  const [question, setQuestion] = useState('')
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [providers, setProviders] = useState<ProviderInfo[]>([])
  const [provider, setProvider] = useState('')
  const [mode, setMode] = useState('general')
  const [conversationId, setConversationId] = useState<string | null>(null)
  const [conversations, setConversations] = useState<Array<{ conversation_id: string; messages: number; last_at: string }>>([])
  const [drafts, setDrafts] = useState<Record<string, Draft>>({})
  const [busy, setBusy] = useState(false)
  const [saving, setSaving] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const loadProviders = useCallback(async () => {
    try {
      const d = await api<{ providers: ProviderInfo[] }>('/ai/providers')
      setProviders(d.providers)
    } catch (e: any) { setError(e.message) }
  }, [])

  const loadConversations = useCallback(async () => {
    try {
      const d = await api<{ conversations: Array<{ conversation_id: string; messages: number; last_at: string }> }>('/assistant/conversations')
      setConversations(d.conversations)
    } catch { /* history is informative only */ }
  }, [])

  useEffect(() => { loadProviders(); loadConversations() }, [loadProviders, loadConversations])

  const draft = (name: string): Draft => drafts[name] ?? EMPTY_DRAFT
  const setDraft = (name: string, patch: Partial<Draft>) =>
    setDrafts(prev => ({ ...prev, [name]: { ...(prev[name] ?? EMPTY_DRAFT), ...patch } }))

  async function send(e: React.FormEvent) {
    e.preventDefault()
    if (!question.trim()) return
    const q = question.trim()
    setMessages(prev => [...prev, { role: 'user', text: q, at: nowIso() }])
    setQuestion('')
    setBusy(true); setError(''); setNotice('')
    try {
      const res = await post('/assistant/chat', {
        message: q,
        mode,
        provider: provider || undefined,
        conversation_id: conversationId || undefined,
      })
      setConversationId(res.conversation_id)
      setMessages(prev => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          at: nowIso(),
          sources: res.sources,
          provider: `${res.provider} / ${res.model}`,
          intent: res.intent,
          confidence: res.intent_confidence,
          format: res.format,
          reasoning: res.reasoning,
          planPreview: res.plan_preview,
          missionId: res.mission_id,
          missionStatus: res.mission_status,
        },
      ])
      loadConversations()
    } catch (err: any) {
      setError(`${err.code || ''} ${err.message}`.trim())
    } finally { setBusy(false) }
  }

  async function openConversation(id: string) {
    try {
      const d = await api<{ conversation_id: string; messages: Array<{ role: string; content: string; created_at: string; sources: string[]; provider: string }> }>(`/assistant/conversations/${id}`)
      setConversationId(id)
      setMessages(d.messages.map(m => ({ role: m.role === 'user' ? 'user' : 'assistant', text: m.content, at: m.created_at, sources: m.sources, provider: m.provider || undefined })))
    } catch (e: any) { setError(e.message) }
  }

  function newConversation() {
    setConversationId(null)
    setMessages([])
    setError(''); setNotice('')
  }

  function exportConversation() {
    if (messages.length === 0) return
    const lines = [
      `# Conversation KALI AI · mode ${mode}`,
      conversationId ? `Conversation : ${conversationId}` : '',
      '',
      ...messages.flatMap(m => [
        `## ${m.role === 'user' ? 'Analyste' : `Assistant${m.provider ? ` (${m.provider})` : ''}`} · ${m.at}`,
        m.intent ? `_Intention : ${m.intent}${m.confidence !== undefined ? ` (confiance ${m.confidence})` : ''}_` : '',
        '',
        m.text,
        m.sources && m.sources.length > 0 ? `\nSources : ${m.sources.join(' · ')}` : '',
        '',
      ]),
      '---',
      'Export généré localement depuis les données réelles de la plateforme.',
    ].filter(Boolean)
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `conversation_${conversationId?.slice(0, 8) || 'nouvelle'}.md`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    setNotice('Conversation exportée en Markdown.')
  }

  async function stopMission(missionId: string) {
    try {
      await post(`/missions/${missionId}/stop`, {})
      setNotice(`Arrêt demandé pour la mission ${missionId.slice(0, 8)}…`)
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
  }

  async function save(providerName: string) {
    const d = draft(providerName)
    const body: Record<string, unknown> = {}
    if (d.api_key.trim()) body.api_key = d.api_key.trim()
    if (d.model.trim()) body.model = d.model.trim()
    if (d.base_url.trim()) body.base_url = d.base_url.trim()
    if (Object.keys(body).length === 0) { setNotice('Aucune modification à enregistrer.'); return }
    setSaving(providerName); setError(''); setNotice('')
    try {
      const res = await api(`/ai/settings/${providerName}`, { method: 'PUT', body: JSON.stringify(body) })
      setProviders(res.providers)
      setDrafts(prev => ({ ...prev, [providerName]: EMPTY_DRAFT }))
      setNotice(`Paramètres ${providerName} enregistrés (clé chiffrée en base, jamais réaffichée).`)
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setSaving('') }
  }

  async function reset(providerName: string) {
    setSaving(providerName); setError(''); setNotice('')
    try {
      const res = await api(`/ai/settings/${providerName}`, { method: 'DELETE' })
      setProviders(res.providers)
      setNotice(`Configuration ${providerName} supprimée : retour aux valeurs par défaut de l'environnement.`)
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setSaving('') }
  }

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
      <div className="space-y-4 xl:col-span-2">
        <ErrorBox error={error} />
        {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

        <div className="flex flex-wrap items-center gap-2">
          <select className="input max-w-[220px]" value={mode} onChange={e => setMode(e.target.value)} title="Le mode restreint le contexte, jamais les permissions">
            {MODES.map(m => <option key={m.value} value={m.value}>{m.label}</option>)}
          </select>
          <select className="input max-w-[200px]" value={provider} onChange={e => setProvider(e.target.value)}>
            <option value="">Fournisseur par défaut</option>
            {providers.map(p => <option key={p.name} value={p.name}>{p.name} — {p.model}</option>)}
          </select>
          <button className="btn-ghost flex items-center gap-1" onClick={newConversation}><Plus className="h-3.5 w-3.5" /> Nouvelle</button>
          <button className="btn-ghost flex items-center gap-1" onClick={exportConversation} disabled={messages.length === 0}><Download className="h-3.5 w-3.5" /> Exporter</button>
          {conversationId && <span className="text-[10px] text-slate-500">conversation <span className="font-mono">{conversationId.slice(0, 10)}…</span></span>}
        </div>

        <div className="card flex h-[600px] flex-col">
          <div className="flex-1 space-y-4 overflow-y-auto pr-2">
            {messages.length === 0 && (
              <div className="py-16 text-center text-sm text-slate-500">
                Posez une question sur l'état réel de l'infrastructure. Les réponses sont ancrées sur la base locale et la base documentaire RAG, avec citations.
              </div>
            )}
            {messages.map((m, idx) => (
              <div key={idx} className={`rounded-lg p-3 text-sm ${m.role === 'user' ? 'ml-12 bg-sky-600/20 text-sky-100' : 'mr-4 border border-slate-700 bg-slate-950/70'}`}>
                <div className="mb-1 flex flex-wrap items-center gap-2 text-[10px] uppercase tracking-wider text-slate-400">
                  {m.role === 'user' ? <><User className="h-3 w-3" /> Analyste</> : <><Bot className="h-3 w-3" /> Assistant {m.provider ? `(${m.provider})` : ''}</>}
                  {m.intent && <span className="rounded bg-slate-800 px-1.5 py-0.5 normal-case text-sky-300">{m.intent}{m.confidence !== undefined ? ` · ${Math.round((m.confidence || 0) * 100)}%` : ''}</span>}
                  {m.format && <span className="rounded bg-slate-800 px-1.5 py-0.5 normal-case text-violet-300">{m.format}</span>}
                  {m.missionStatus && <StatusBadge value={m.missionStatus === 'COMPLETED' ? 'ok' : m.missionStatus === 'RUNNING' ? 'potential' : 'unverified'} />}
                </div>
                <div className="whitespace-pre-wrap">{m.text}</div>

                {m.reasoning && (m.reasoning.hypotheses?.length > 0 || m.reasoning.missing_information?.length > 0 || m.reasoning.contradictions?.length > 0) && (
                  <details className="mt-2 rounded border border-slate-800 bg-slate-900/40 p-2 text-[11px]">
                    <summary className="cursor-pointer text-slate-400">Raisonnement structuré (action proposée : {m.reasoning.proposed_action})</summary>
                    <div className="mt-1 space-y-1">
                      {m.reasoning.hypotheses?.map((h: any, i: number) => (
                        <div key={i} className="text-slate-400">• {h.hypothesis} <span className="text-sky-300">({Math.round((h.confidence || 0) * 100)}%)</span> <span className="text-slate-600">— {h.basis}</span></div>
                      ))}
                      {m.reasoning.missing_information?.map((item: string, i: number) => <div key={`m${i}`} className="text-amber-300">Manque : {item}</div>)}
                      {m.reasoning.contradictions?.map((item: string, i: number) => <div key={`c${i}`} className="text-red-300">Contradiction : {item}</div>)}
                    </div>
                  </details>
                )}

                {m.planPreview && (
                  <details className="mt-2 rounded border border-sky-900/50 bg-sky-950/20 p-2 text-[11px]" open>
                    <summary className="cursor-pointer text-sky-300">
                      Plan proposé · moteur {m.planPreview.engine} · {m.planPreview.task_count} tâche(s) {m.planPreview.requires_approval ? '· approbation requise' : ''} · non exécuté
                    </summary>
                    <div className="mt-1 space-y-0.5">
                      {m.planPreview.tasks?.map((t: any, i: number) => (
                        <div key={i} className="text-slate-400">{i + 1}. <span className="text-sky-300">{t.agent_id}</span> → {t.task_type}{t.depends_on?.length ? <span className="text-slate-600"> (dépend de {t.depends_on.length})</span> : ''}</div>
                      ))}
                    </div>
                    <div className="mt-1 text-[10px] text-slate-500">{m.planPreview.engine_reason}</div>
                  </details>
                )}

                {m.missionId && (
                  <div className="mt-2 flex flex-wrap items-center gap-2 rounded border border-slate-800 px-2 py-1 text-[11px]">
                    <span className="text-slate-400">Mission <span className="font-mono text-sky-300">{m.missionId.slice(0, 10)}…</span></span>
                    <StatusBadge value={{ READY: 'ok', RUNNING: 'potential', COMPLETED: 'ok', FAILED: 'failed', PAUSED: 'denied', WAITING_APPROVAL: 'potential', CANCELLED: 'unverified', SCHEDULED: 'unverified', REFUSED: 'failed' }[m.missionStatus || ''] || 'unverified'} />
                    <span className="text-slate-500">{m.missionStatus}</span>
                    {m.missionStatus === 'RUNNING' && <button className="text-red-300 hover:underline" onClick={() => stopMission(m.missionId!)}><Square className="mr-0.5 inline h-2.5 w-2.5" />Arrêter</button>}
                    {onNavigate && <button className="text-sky-400 hover:underline" onClick={() => onNavigate('missions')}>Ouvrir la mission →</button>}
                  </div>
                )}

                {m.sources && m.sources.length > 0 && (
                  <div className="mt-2 border-t border-slate-800 pt-2 text-[11px] text-slate-400">Sources : {m.sources.join(' · ')}</div>
                )}
              </div>
            ))}
          </div>
          <form onSubmit={send} className="mt-4 flex gap-2">
            <input className="input" placeholder="Ex. Quelle est la posture de sécurité actuelle ?" value={question} onChange={e => setQuestion(e.target.value)} />
            <button className="btn flex items-center gap-1" disabled={busy}><Send className="h-3.5 w-3.5" />{busy ? '…' : 'Envoyer'}</button>
          </form>
        </div>
      </div>

      <div className="space-y-4">
        <div className="card space-y-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><History className="h-4 w-4 text-sky-400" /> Historique des conversations</h2>
          <div className="max-h-52 space-y-1 overflow-y-auto">
            {conversations.map(c => (
              <button key={c.conversation_id} onClick={() => openConversation(c.conversation_id)} className={`flex w-full items-center justify-between rounded border px-2 py-1 text-left text-[11px] transition ${conversationId === c.conversation_id ? 'border-sky-500/50 bg-sky-600/10 text-sky-200' : 'border-slate-800 text-slate-300 hover:border-slate-600'}`}>
                <span className="font-mono">{c.conversation_id.slice(0, 10)}…</span>
                <span className="text-slate-500">{c.messages} msg</span>
              </button>
            ))}
            {conversations.length === 0 && <Empty text="Aucune conversation enregistrée." />}
          </div>
        </div>

        <div className="card space-y-3">
          <div>
            <h2 className="text-sm font-semibold">Clés API &amp; modèles</h2>
            <p className="mt-1 text-[10px] text-slate-500">Clés chiffrées (Fernet) en base locale, jamais renvoyées par l'API.</p>
          </div>
          {providers.filter(p => p.name !== 'local').map(p => (
            <div key={p.name} className="space-y-2 rounded-lg border border-slate-800 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-sky-300">{p.name}</span>
                <span className={`text-[10px] ${p.configured ? 'text-emerald-400' : 'text-slate-500'}`}>{p.configured ? `configuré (${p.source})` : 'non configuré'}</span>
              </div>
              {p.api_key_url && !p.configured && (
                <a className="text-[10px] text-sky-400 hover:underline" href={p.api_key_url} target="_blank" rel="noreferrer">Obtenir une clé (offre gratuite possible) →</a>
              )}
              <input className="input text-xs" placeholder={p.model} value={draft(p.name).model} onChange={e => setDraft(p.name, { model: e.target.value })} />
              <input className="input text-xs" placeholder={p.base_url} value={draft(p.name).base_url} onChange={e => setDraft(p.name, { base_url: e.target.value })} />
              {p.name !== 'ollama' && (
                <input className="input text-xs" type="password" autoComplete="new-password" placeholder={p.configured ? 'Clé enregistrée (chiffrée) — saisir pour remplacer' : 'Saisir la clé API'} value={draft(p.name).api_key} onChange={e => setDraft(p.name, { api_key: e.target.value })} />
              )}
              <div className="flex gap-2">
                <button className="btn flex-1" disabled={saving === p.name} onClick={() => save(p.name)}>{saving === p.name ? '…' : 'Enregistrer'}</button>
                <button className="btn-ghost" disabled={saving === p.name} onClick={() => reset(p.name)}>Supprimer</button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
