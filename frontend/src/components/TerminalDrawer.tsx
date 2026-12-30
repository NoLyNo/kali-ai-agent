import { useCallback, useEffect, useRef, useState } from 'react'
import { Copy, Maximize2, Minimize2, Plus, SquareTerminal, X } from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { getToken } from '../api'

const THEME = {
  background: '#020617',
  foreground: '#e2e8f0',
  cursor: '#38bdf8',
  selectionBackground: '#1e3a5f',
  black: '#0f172a',
  red: '#f87171',
  green: '#34d399',
  yellow: '#fbbf24',
  blue: '#38bdf8',
  magenta: '#c084fc',
  cyan: '#22d3ee',
  white: '#e2e8f0',
}

type ConnectionState = 'disconnected' | 'connecting' | 'connected' | 'unavailable'

export default function TerminalDrawer({ open, onClose, initialCommand }: { open: boolean; onClose: () => void; initialCommand?: string | null }) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const [state, setState] = useState<ConnectionState>('disconnected')
  const [pending, setPending] = useState('')
  const [approvalId, setApprovalId] = useState('')
  const [fullscreen, setFullscreen] = useState(false)
  const [startedAt, setStartedAt] = useState<Date | null>(null)
  const [notice, setNotice] = useState('')

  const writeLine = useCallback((text: string, color = '\x1b[90m') => {
    termRef.current?.write(`\r\n${color}${text}\x1b[0m\r\n`)
  }, [])

  const connect = useCallback(() => {
    const term = termRef.current
    const token = getToken()
    if (!term || !token) return
    wsRef.current?.close()
    term.reset()
    setState('connecting')
    setNotice('')
    term.write('\x1b[90mConnexion au terminal sécurisé…\x1b[0m\r\n')
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${proto}//${location.host}/ws/terminal`, ['bearer', token])
    wsRef.current = ws
    ws.onopen = () => setStartedAt(new Date())
    ws.onmessage = (event) => {
      let message: any
      try { message = JSON.parse(event.data) } catch { return }
      if (message.type === 'ready') {
        setState('connected')
        term.write(`\x1b[32mSession ${message.session_id} · ${message.shell} · pid ${message.pid}\x1b[0m\r\n`)
      } else if (message.type === 'output') {
        term.write(message.data)
      } else if (message.type === 'policy') {
        if (message.allowed) {
          term.write(`\r\n\x1b[90m[policy ${message.category}] autorisé\x1b[0m\r\n`)
        } else {
          term.write(`\r\n\x1b[31m[POLICY ${message.category}] refusé : ${message.reason}\x1b[0m\r\n`)
        }
      } else if (message.type === 'unavailable') {
        setState('unavailable')
        setNotice(message.reason)
        term.write(`\x1b[33mTerminal indisponible : ${message.reason}\x1b[0m\r\n`)
      } else if (message.type === 'closed') {
        setState('disconnected')
        term.write(`\x1b[33mSession fermée : ${message.reason}\x1b[0m\r\n`)
      }
    }
    ws.onclose = () => setState(prev => (prev === 'unavailable' ? prev : 'disconnected'))
    ws.onerror = () => setState(prev => (prev === 'unavailable' ? prev : 'disconnected'))
    fitRef.current?.fit()
  }, [])

  const pendingRef = useRef('')
  const approvalIdRef = useRef('')
  approvalIdRef.current = approvalId

  // A tool page can pre-fill a command: it is only DISPLAYED, the policy still
  // runs on Enter and nothing is executed automatically.
  useEffect(() => {
    if (open && initialCommand) {
      pendingRef.current = initialCommand
      setPending(initialCommand)
    }
  }, [open, initialCommand])

  useEffect(() => {
    if (!open || !containerRef.current || termRef.current) return
    const term = new Terminal({
      fontFamily: "'Cascadia Mono', Consolas, monospace",
      fontSize: 12,
      theme: THEME,
      cursorBlink: true,
      convertEol: true,
      scrollback: 2000,
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(containerRef.current)
    fit.fit()
    termRef.current = term
    fitRef.current = fit
    // Registered once: reads the live socket from the ref (no duplicate handlers on reconnect).
    term.onData(data => {
      const ws = wsRef.current
      if (!ws || ws.readyState !== WebSocket.OPEN) return
      if (data === '\r') {
        const line = pendingRef.current
        pendingRef.current = ''
        setPending('')
        ws.send(JSON.stringify({ type: 'input', data: line, approval_id: approvalIdRef.current || undefined }))
      } else if (data === '\x7f') {
        pendingRef.current = pendingRef.current.slice(0, -1)
        setPending(pendingRef.current)
      } else if (data === '\x03') {
        pendingRef.current = ''
        setPending('')
        term.write('^C\r\n')
      } else if (data >= ' ') {
        pendingRef.current += data
        setPending(pendingRef.current)
      }
    })
    connect()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  useEffect(() => {
    if (!open) return
    const observer = new ResizeObserver(() => {
      fitRef.current?.fit()
      const term = termRef.current
      const ws = wsRef.current
      if (term && ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', rows: term.rows, cols: term.cols }))
    })
    if (containerRef.current) observer.observe(containerRef.current)
    return () => observer.disconnect()
  }, [open])

  function disconnect() {
    wsRef.current?.close()
    wsRef.current = null
    setState('disconnected')
  }

  function close() {
    disconnect()
    onClose()
  }

  function copyOutput() {
    const term = termRef.current
    if (!term) return
    term.selectAll()
    const text = term.getSelection()
    term.clearSelection()
    navigator.clipboard?.writeText(text).then(() => setNotice('Sortie copiée.')).catch(() => setNotice('Copie impossible dans ce navigateur.'))
  }

  if (!open) return null

  const stateBadge = {
    connected: { label: 'connecté', cls: 'bg-emerald-600/20 text-emerald-300' },
    connecting: { label: 'connexion…', cls: 'bg-amber-600/20 text-amber-300' },
    disconnected: { label: 'déconnecté', cls: 'bg-slate-700/40 text-slate-300' },
    unavailable: { label: 'indisponible', cls: 'bg-red-600/20 text-red-300' },
  }[state]

  return (
    <div className={`fixed right-0 top-0 z-40 flex h-full flex-col border-l border-slate-800 bg-slate-950 shadow-2xl transition-all duration-150 ${fullscreen ? 'w-full' : 'w-full max-w-[560px]'}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-3 py-2">
        <div className="flex items-center gap-2">
          <SquareTerminal className="h-4 w-4 text-sky-400" />
          <span className="text-sm font-semibold">Terminal</span>
          <span className={`rounded px-1.5 py-0.5 text-[9px] uppercase ${stateBadge.cls}`}>{stateBadge.label}</span>
          {startedAt && <span className="text-[10px] text-slate-500">depuis {startedAt.toLocaleTimeString('fr-FR')}</span>}
        </div>
        <div className="flex items-center gap-1">
          <button className="btn-ghost !px-2 !py-1" title="Nouvelle session" aria-label="Nouvelle session" onClick={connect}><Plus className="h-3.5 w-3.5" /></button>
          <button className="btn-ghost !px-2 !py-1" title="Copier la sortie" aria-label="Copier la sortie" onClick={copyOutput}><Copy className="h-3.5 w-3.5" /></button>
          <button className="btn-ghost !px-2 !py-1" title={fullscreen ? 'Réduire' : 'Plein écran'} aria-label={fullscreen ? 'Réduire' : 'Plein écran'} onClick={() => setFullscreen(f => !f)}>
            {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
          <button className="btn-ghost !px-2 !py-1" title="Fermer" aria-label="Fermer le terminal" onClick={close}><X className="h-3.5 w-3.5" /></button>
        </div>
      </div>

      {notice && <div className="border-b border-amber-500/30 bg-amber-950/30 px-3 py-1 text-[11px] text-amber-200">{notice}</div>}

      <div className="min-h-0 flex-1 p-2" ref={containerRef} />

      <div className="space-y-1 border-t border-slate-800 px-3 py-1.5 text-[11px]">
        <div>
          <span className="text-slate-500">commande :</span>{' '}
          <span className="font-mono text-sky-300">{pending || '…'}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input max-w-[240px] !py-1 text-[10px]"
            placeholder="ID d'approbation (sudo)"
            value={approvalId}
            onChange={e => setApprovalId(e.target.value)}
            aria-label="Identifiant d'approbation pour sudo"
          />
          <span className="text-[10px] text-slate-600">
            sudo : créez l'approbation dans Privilèges → Terminal sudo. Le mot de passe n'est jamais saisi ici : sudo tourne en mode -n.
          </span>
        </div>
        <div className="text-[10px] text-slate-600">Entrée = envoyer (filtré par la policy) · Ctrl+C = effacer · chaque ligne est auditée</div>
      </div>
    </div>
  )
}
