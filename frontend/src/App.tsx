import { useEffect, useState } from 'react'
import {
  Activity, Archive, Bot, ClipboardCheck, Clock, Crosshair, Cpu, FileText, Flag, Flame, FlaskConical, GitBranch, Globe,
  KeySquare, Layers, LayoutDashboard, LogOut, Map, Network, PanelLeftClose, PanelLeftOpen, Radar, Search, Server, Settings, ShieldAlert, ShieldCheck, ShieldHalf,
  Siren, SquareTerminal, Users, Wifi, Wrench,
} from 'lucide-react'
import { api, getToken, post, setToken, setUnauthorizedHandler } from './api'
import type { EventMessage, Section } from './types'
import Overview from './components/Overview'
import NetworkMap from './components/NetworkMap'
import NetworkScanner from './components/NetworkScanner'
import EquipmentOnboarding from './components/EquipmentOnboarding'
import Vulnerabilities from './components/Vulnerabilities'
import LiveMonitoring from './components/LiveMonitoring'
import AgentsConsole from './components/AgentsConsole'
import Assessments from './components/Assessments'
import Campaigns from './components/Campaigns'
import ConfigCenter from './components/ConfigCenter'
import Automation from './components/Automation'
import Missions from './components/Missions'
import SecurityIntelligence from './components/SecurityIntelligence'
import WebSecurity from './components/WebSecurity'
import ThreatHunting from './components/ThreatHunting'
import FirewallManager from './components/FirewallManager'
import ADSecurity from './components/ADSecurity'
import Compliance from './components/Compliance'
import ExploitationLab from './components/ExploitationLab'
import Soc from './components/Soc'
import ToolsManager from './components/ToolsManager'
import PrivilegeCenter from './components/PrivilegeCenter'
import TerminalDrawer from './components/TerminalDrawer'
import AgentLifecyclePill, { type LifecycleView } from './components/AgentLifecyclePill'
import AIAssistant from './components/AIAssistant'
import Reports from './components/Reports'
import SettingsPanel from './components/SettingsPanel'

const NAV: Array<{ id: Section; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Vue d’ensemble', icon: LayoutDashboard },
  { id: 'map', label: 'Carte réseau', icon: Map },
  { id: 'scanner', label: 'Scanner réseau', icon: Radar },
  { id: 'websecurity', label: 'Sécurité web', icon: Globe },
  { id: 'equipment', label: 'Équipements', icon: Server },
  { id: 'vulnerabilities', label: 'Vulnérabilités', icon: ShieldAlert },
  { id: 'monitoring', label: 'Supervision', icon: Activity },
  { id: 'agents', label: 'Agents & tâches', icon: Cpu },
  { id: 'assessments', label: 'Red / Blue / Purple', icon: Crosshair },
  { id: 'campaigns', label: 'Campagnes', icon: Flag },
  { id: 'configs', label: 'Configurations', icon: Archive },
  { id: 'automation', label: 'Automatisation', icon: Clock },
  { id: 'missions', label: 'Missions', icon: GitBranch },
  { id: 'security_intelligence', label: 'Security Intelligence', icon: Layers },
  { id: 'soc', label: 'SOC Blue Team', icon: Siren },
  { id: 'hunting', label: 'Chasse aux menaces', icon: Search },
  { id: 'exploitation', label: 'Validation labo', icon: FlaskConical },
  { id: 'tools', label: 'Outils & ressources', icon: Wrench },
  { id: 'privileges', label: 'Privilèges', icon: KeySquare },
  { id: 'firewall', label: 'Pare-feu', icon: Flame },
  { id: 'ad', label: 'Active Directory', icon: Users },
  { id: 'compliance', label: 'Conformité', icon: ClipboardCheck },
  { id: 'assistant', label: 'Assistant IA', icon: Bot },
  { id: 'reports', label: 'Rapports', icon: FileText },
  { id: 'settings', label: 'Paramètres', icon: Settings },
]

function Login({ onLogin, expired = false }: { onLogin: () => void; expired?: boolean }) {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [mfaToken, setMfaToken] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      if (mfaToken) {
        const res = await post<{ access_token: string }>('/auth/mfa/verify', { mfa_token: mfaToken, code })
        setToken(res.access_token)
        onLogin()
        return
      }
      const res = await post<{ access_token?: string; mfa_required?: boolean; mfa_token?: string }>('/auth/login', { username, password })
      if (res.mfa_required && res.mfa_token) {
        setMfaToken(res.mfa_token)
        setCode('')
        return
      }
      if (res.access_token) setToken(res.access_token)
      onLogin()
    } catch (err: any) {
      setError(err.message || 'Échec de connexion')
    } finally { setBusy(false) }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6">
      <form onSubmit={submit} className="card w-full max-w-md space-y-4">
        <div className="flex items-center gap-3">
          <ShieldHalf className="h-8 w-8 text-sky-400" />
          <div>
            <h1 className="text-lg font-bold">KALI AI NETWORK SECURITY AGENT</h1>
            <p className="text-xs text-slate-400">Authentification obligatoire · mode passif par défaut</p>
          </div>
        </div>
        {expired && !mfaToken && (
          <p className="rounded-md border border-amber-500/40 bg-amber-950/50 px-3 py-2 text-xs text-amber-200">
            Session expirée ou révoquée : reconnectez-vous pour continuer.
          </p>
        )}
        {mfaToken ? (
          <>
            <p className="text-xs text-slate-300">Code à deux facteurs requis (application d'authentification).</p>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Code à 6 chiffres</label>
              <input className="input tracking-[0.4em]" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoFocus value={code} onChange={e => setCode(e.target.value.replace(/\D/g, ''))} required />
            </div>
            {error && <p className="rounded-md bg-red-950/60 px-3 py-2 text-xs text-red-300">{error}</p>}
            <button className="btn w-full" disabled={busy || code.length !== 6}>{busy ? 'Vérification…' : 'Vérifier le code'}</button>
            <button type="button" className="btn-ghost w-full" onClick={() => { setMfaToken(''); setCode(''); setError('') }}>Retour</button>
          </>
        ) : (
          <>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Utilisateur</label>
              <input className="input" value={username} onChange={e => setUsername(e.target.value)} required />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Mot de passe</label>
              <input className="input" type="password" value={password} onChange={e => setPassword(e.target.value)} required />
            </div>
            {error && <p className="rounded-md bg-red-950/60 px-3 py-2 text-xs text-red-300">{error}</p>}
            <button className="btn w-full" disabled={busy}>{busy ? 'Connexion…' : 'Se connecter'}</button>
          </>
        )}
      </form>
    </div>
  )
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(getToken()))
  const [sessionExpired, setSessionExpired] = useState(false)
  const [section, setSection] = useState<Section>('overview')
  const [collapsed, setCollapsed] = useState(false)
  const [terminalOpen, setTerminalOpen] = useState(false)
  const [terminalCommand, setTerminalCommand] = useState<string | null>(null)
  const [lifecycle, setLifecycle] = useState<LifecycleView | null>(null)
  const [lifecycleBusy, setLifecycleBusy] = useState(false)
  const [mode, setMode] = useState('observation')
  const [events, setEvents] = useState<EventMessage[]>([])
  const [wsConnected, setWsConnected] = useState(false)

  // Any authorized request answered with 401 leaves the dashboard cleanly.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthenticated(false)
      setSessionExpired(true)
      setWsConnected(false)
      setEvents([])
    })
    return () => setUnauthorizedHandler(null)
  }, [])

  useEffect(() => {
    if (!authenticated) return
    api<{ mode: string }>('/system/mode').then(d => setMode(d.mode)).catch(() => {})
    api<{ events: EventMessage[] }>('/events/history').then(d => setEvents(d.events.slice(-20))).catch(() => {})

    let stopped = false
    let retry: number | undefined
    let ws: WebSocket | null = null

    const connect = () => {
      const token = getToken()
      if (!token || stopped) return
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
      // Token sent as a subprotocol, never in the URL.
      ws = new WebSocket(`${proto}//${location.host}/ws/events`, ['bearer', token])
      ws.onopen = () => setWsConnected(true)
      ws.onclose = async () => {
        setWsConnected(false)
        if (stopped) return
        try {
          await api('/auth/me') // 401 triggers the global logout handler
          if (!stopped) retry = window.setTimeout(connect, 3000)
        } catch { /* session gone or server unreachable */ }
      }
      ws.onmessage = (msg) => {
        try {
          const event = JSON.parse(msg.data) as EventMessage
          setEvents(prev => [...prev.slice(-49), event])
        } catch { /* ignore malformed frames */ }
      }
    }
    connect()
    return () => {
      stopped = true
      if (retry) window.clearTimeout(retry)
      ws?.close()
    }
  }, [authenticated])

  useEffect(() => {
    if (!authenticated) return
    api<LifecycleView>('/agents/lifecycle').then(setLifecycle).catch(() => {})
  }, [authenticated])

  // State updates come from the existing WebSocket, never from HTTP polling.
  useEffect(() => {
    const last = events[events.length - 1]
    if (last?.type === 'agent.lifecycle') {
      const payload = last.payload as { state?: string; detail?: string }
      setLifecycle(prev => ({
        state: payload.state || 'STOPPED',
        running: payload.state === 'RUNNING',
        last_started_at: prev?.last_started_at ?? null,
        last_error: payload.state === 'FAILED' ? payload.detail || '' : prev?.last_error || '',
        started_by: prev?.started_by ?? null,
      }))
    }
  }, [events])

  async function controlLifecycle(action: 'start' | 'stop') {
    setLifecycleBusy(true)
    try {
      const res = await post<LifecycleView>('/agents/control', { action })
      setLifecycle(prev => ({ ...(prev || {}), ...res }))
    } catch (e: any) {
      setLifecycle(prev => ({ ...(prev || { state: 'FAILED', running: false }), state: 'FAILED', running: false, last_error: e.message }))
    } finally {
      setLifecycleBusy(false)
    }
  }

  async function logout() {
    try { await post('/auth/logout', {}) } catch { /* ignore */ }
    setToken(null)
    setAuthenticated(false)
    setEvents([])
  }

  if (!authenticated) return <Login expired={sessionExpired} onLogin={() => { setAuthenticated(true); setSessionExpired(false) }} />

  return (
    <div className="flex h-screen overflow-hidden bg-slate-950">
      <aside className={`flex shrink-0 flex-col border-r border-slate-800 bg-slate-900/60 transition-all duration-150 ${collapsed ? 'w-16' : 'w-64'}`}>
        <div className={`flex items-center gap-2 border-b border-slate-800 py-4 ${collapsed ? 'justify-center px-2' : 'px-4'}`}>
          <ShieldCheck className="h-7 w-7 shrink-0 text-sky-400" />
          {!collapsed && (
            <div className="min-w-0">
              <div className="truncate text-sm font-bold tracking-wide">KALI AI AGENT</div>
              <div className="truncate text-[10px] uppercase tracking-widest text-slate-400">Network Security</div>
            </div>
          )}
          <button
            aria-label={collapsed ? 'Déployer la navigation' : 'Réduire la navigation'}
            title={collapsed ? 'Déployer la navigation' : 'Réduire la navigation'}
            onClick={() => setCollapsed(prev => !prev)}
            className={`btn-ghost !px-1.5 !py-1 ${collapsed ? 'hidden' : 'ml-auto'}`}
          >
            <PanelLeftClose className="h-4 w-4" />
          </button>
        </div>
        {collapsed && (
          <button aria-label="Déployer la navigation" onClick={() => setCollapsed(false)} className="btn-ghost mx-auto mt-2 !px-1.5 !py-1">
            <PanelLeftOpen className="h-4 w-4" />
          </button>
        )}
        <nav className="min-h-0 flex-1 space-y-1 overflow-y-auto p-2">
          {NAV.map(item => {
            const Icon = item.icon
            const active = section === item.id
            return (
              <button
                key={item.id}
                onClick={() => setSection(item.id)}
                title={collapsed ? item.label : undefined}
                aria-current={active ? 'page' : undefined}
                className={`flex w-full items-center gap-3 rounded-lg py-2 text-sm transition duration-150 ${
                  collapsed ? 'justify-center px-2' : 'px-3'
                } ${active ? 'border border-sky-500/30 bg-sky-600/20 text-sky-300' : 'text-slate-300 hover:bg-slate-800/70'}`}
              >
                <Icon className="h-4 w-4 shrink-0" /> {!collapsed && <span className="truncate">{item.label}</span>}
              </button>
            )
          })}
        </nav>
        <div className={`space-y-3 border-t border-slate-800 p-3 ${collapsed ? 'flex flex-col items-center' : ''}`}>
          {!collapsed && (
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">Mode</span>
              <span className={`badge ${mode === 'remediation' ? 'bg-amber-600/30 text-amber-300' : mode === 'audit' ? 'bg-sky-600/30 text-sky-300' : 'bg-emerald-600/30 text-emerald-300'}`}>{mode}</span>
            </div>
          )}
          <div className={`flex items-center text-xs ${collapsed ? '' : 'justify-between'}`} title={`Flux temps réel : ${wsConnected ? 'connecté' : 'déconnecté'}`}>
            {!collapsed && <span className="text-slate-400">Flux temps réel</span>}
            <span className="flex items-center gap-1 text-xs">
              <Wifi className={`h-3.5 w-3.5 ${wsConnected ? 'text-emerald-400' : 'text-slate-500'}`} />
              {!collapsed && (wsConnected ? 'connecté' : 'déconnecté')}
            </span>
          </div>
          <button onClick={logout} aria-label="Déconnexion" className="btn-ghost flex w-full items-center justify-center gap-2">
            <LogOut className="h-4 w-4" /> {!collapsed && 'Déconnexion'}
          </button>
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-y-auto p-4 md:p-6">
        <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <h1 className="truncate text-xl font-semibold text-slate-100">{NAV.find(n => n.id === section)?.label}</h1>
            <p className="truncate text-xs text-slate-400">Données réelles uniquement · périmètre autorisé contraigné par politique</p>
          </div>
          <div className="flex shrink-0 items-center gap-3 text-xs text-slate-400">
            <AgentLifecyclePill lifecycle={lifecycle} busy={lifecycleBusy} onControl={controlLifecycle} />
            <span className="flex items-center gap-2" title={`${events.length} événements reçus en mémoire depuis la connexion`}>
              <Network className="h-4 w-4 text-sky-400" />
              <span className="tabular-nums">{events.length}</span> événements
            </span>
            <button className="btn-ghost flex items-center gap-1.5 text-[11px]" onClick={() => setTerminalOpen(true)} aria-label="Ouvrir le terminal">
              <SquareTerminal className="h-3.5 w-3.5" /> Terminal
            </button>
          </div>
        </header>

        {section === 'overview' && <Overview onNavigate={setSection} events={events} agentRunning={lifecycle?.running ?? true} />}
        {section === 'map' && <NetworkMap />}
        {section === 'scanner' && <NetworkScanner />}
        {section === 'equipment' && <EquipmentOnboarding />}
        {section === 'vulnerabilities' && <Vulnerabilities />}
        {section === 'monitoring' && <LiveMonitoring events={events} />}
        {section === 'agents' && <AgentsConsole lifecycle={lifecycle} lifecycleBusy={lifecycleBusy} onLifecycle={controlLifecycle} />}
        {section === 'assessments' && <Assessments />}
        {section === 'campaigns' && <Campaigns />}
        {section === 'configs' && <ConfigCenter />}
        {section === 'automation' && <Automation />}
        {section === 'missions' && <Missions />}
        {section === 'security_intelligence' && <SecurityIntelligence onNavigate={setSection} />}
        {section === 'websecurity' && <WebSecurity />}
        {section === 'hunting' && <ThreatHunting />}
        {section === 'firewall' && <FirewallManager />}
        {section === 'ad' && <ADSecurity />}
        {section === 'compliance' && <Compliance />}
        {section === 'exploitation' && <ExploitationLab />}
        {section === 'soc' && <Soc />}
        {section === 'tools' && (
          <ToolsManager
            onOpenTerminal={(command) => {
              setTerminalCommand(command)
              setTerminalOpen(true)
            }}
          />
        )}
        {section === 'privileges' && <PrivilegeCenter />}
        {section === 'assistant' && <AIAssistant onNavigate={setSection} />}
        {section === 'reports' && <Reports />}
        {section === 'settings' && <SettingsPanel />}
        <TerminalDrawer open={terminalOpen} initialCommand={terminalCommand} onClose={() => { setTerminalOpen(false); setTerminalCommand(null) }} />
      </main>
    </div>
  )
}
