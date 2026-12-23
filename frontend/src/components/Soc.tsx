import { useCallback, useEffect, useRef, useState } from 'react'
import { Activity, Bug, FileText, ShieldAlert, Upload } from 'lucide-react'
import { api, patch, post, upload } from '../api'
import type { SocEvent, SocIncident, SocOverview, YaraResult, YaraStatus } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'

const INCIDENT_STATUSES = ['new', 'investigating', 'contained', 'resolved', 'closed', 'false_positive']

const STATUS_COLORS: Record<string, string> = {
  new: 'potential', investigating: 'denied', contained: 'confirmed',
  resolved: 'ok', closed: 'unverified', false_positive: 'false_positive',
}

export default function Soc() {
  const [overview, setOverview] = useState<SocOverview | null>(null)
  const [incidents, setIncidents] = useState<SocIncident[]>([])
  const [events, setEvents] = useState<SocEvent[]>([])
  const [expanded, setExpanded] = useState<SocIncident | null>(null)
  const [playbook, setPlaybook] = useState<any>(null)
  const [yara, setYara] = useState<YaraStatus | null>(null)
  const [yaraResult, setYaraResult] = useState<YaraResult | null>(null)
  const [ingestResult, setIngestResult] = useState<any>(null)
  const [assignee, setAssignee] = useState('')
  const [newTitle, setNewTitle] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')
  const logInput = useRef<HTMLInputElement>(null)
  const yaraInput = useRef<HTMLInputElement>(null)

  const load = useCallback(async () => {
    try {
      const [o, i, e, y] = await Promise.all([
        api<SocOverview>('/soc/overview'),
        api<SocIncident[]>('/soc/incidents'),
        api<SocEvent[]>('/soc/events?limit=100'),
        api<YaraStatus>('/soc/yara/status'),
      ])
      setOverview(o); setIncidents(i); setEvents(e); setYara(y)
      setError('')
    } catch (err: any) { setError(err.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); setError(''); setNotice('')
    try { const res = await fn(); setNotice(message); await load(); return res }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function ingestLog() {
    const file = logInput.current?.files?.[0]
    if (!file) return
    await act('ingest', async () => {
      const res = await upload('/soc/logs/ingest', file, { source: file.name })
      setIngestResult(res)
      return res
    }, 'Journaux importés et analysés.')
    if (logInput.current) logInput.current.value = ''
  }

  async function scanSample() {
    const file = yaraInput.current?.files?.[0]
    if (!file) return
    await act('yara', async () => {
      const res = await upload<YaraResult>('/soc/yara/scan', file)
      setYaraResult(res)
      return res
    }, 'Échantillon analysé.')
    if (yaraInput.current) yaraInput.current.value = ''
  }

  async function setStatus(incident: SocIncident, status: string) {
    await act(`status-${incident.id}`, () => patch(`/soc/incidents/${incident.id}`, { status }), `Incident ${incident.id.slice(0, 8)} → ${status}.`)
    if (expanded?.id === incident.id) {
      setExpanded(await api<SocIncident>(`/soc/incidents/${incident.id}`).catch(() => null))
    }
  }

  async function assign(incident: SocIncident) {
    if (!assignee.trim()) return
    await act(`assign-${incident.id}`, () => patch(`/soc/incidents/${incident.id}`, { assignee: assignee.trim() }), 'Incident assigné.')
    setAssignee('')
  }

  async function createIncident(e: React.FormEvent) {
    e.preventDefault()
    await act('create', () => post('/soc/incidents', { title: newTitle, severity: 'medium' }), 'Incident créé.')
    setNewTitle('')
  }

  async function toggle(incident: SocIncident) {
    if (expanded?.id === incident.id) { setExpanded(null); setPlaybook(null); return }
    try {
      const [detail, pb] = await Promise.all([
        api<SocIncident>(`/soc/incidents/${incident.id}`),
        api<any>(`/soc/incidents/${incident.id}/playbook`).catch(() => null),
      ])
      setExpanded(detail)
      setPlaybook(pb)
    } catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          { label: 'Incidents ouverts', value: overview?.incidents.open ?? '—', icon: ShieldAlert, color: 'text-red-400' },
          { label: 'Incidents total', value: overview?.incidents.total ?? '—', icon: Bug, color: 'text-amber-400' },
          { label: 'Événements normalisés', value: overview?.events.total ?? '—', icon: Activity, color: 'text-sky-400' },
          { label: 'Alertes ouvertes', value: overview?.alerts_open ?? '—', icon: ShieldAlert, color: 'text-orange-400' },
        ].map(k => {
          const Icon = k.icon
          return (
            <div key={k.label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">{k.label}<Icon className={`h-3.5 w-3.5 ${k.color}`} /></div>
              <div className="mt-1 text-2xl font-bold text-slate-100">{k.value}</div>
            </div>
          )
        })}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <div className="card space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Gestion des incidents ({incidents.length})</h2>
              <form onSubmit={createIncident} className="flex gap-2">
                <input className="input max-w-[220px]" placeholder="Nouvel incident manuel…" value={newTitle} onChange={e => setNewTitle(e.target.value)} minLength={3} required />
                <button className="btn-ghost">Créer</button>
              </form>
            </div>
            {incidents.length === 0 ? <Empty text="Aucun incident. Importez des journaux ou créez-en un." /> : (
              <div className="space-y-2">
                {incidents.map(i => (
                  <div key={i.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button onClick={() => toggle(i)} className="text-left font-semibold text-slate-200 hover:text-sky-300">{i.title}</button>
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge value={i.severity} />
                        <StatusBadge value={STATUS_COLORS[i.status] || i.status} />
                        <select className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px]" value={i.status} onChange={e => setStatus(i, e.target.value)} disabled={busy === `status-${i.id}`}>
                          {INCIDENT_STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
                        </select>
                      </div>
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                      <span>{i.source}</span>
                      {i.assignee ? <span>assigné à {i.assignee}</span> : <span>non assigné</span>}
                      <span>{fmtDate(i.created_at)}</span>
                      {i.alert_ids.length > 0 && <span>{i.alert_ids.length} alerte(s) liée(s)</span>}
                      <span className="ml-auto flex items-center gap-1">
                        <input className="w-28 rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-200" placeholder="assigner à…" value={assignee} onChange={e => setAssignee(e.target.value)} />
                        <button className="text-sky-400 hover:underline" onClick={() => assign(i)}>Assigner</button>
                      </span>
                    </div>
                    {expanded?.id === i.id && (
                      <div className="mt-2 space-y-2 border-t border-slate-800 pt-2">
                        {expanded.description && <p className="whitespace-pre-wrap text-[11px] text-slate-400">{expanded.description}</p>}
                        <div className="space-y-1">
                          {(expanded.timeline || []).map((entry, idx) => (
                            <div key={idx} className="flex gap-2 text-[10px] text-slate-500">
                              <span className="shrink-0 font-mono text-slate-400">{fmtDate(entry.at)}</span>
                              <span className="text-sky-300">{entry.action}</span>
                              <span>{entry.note}</span>
                              <span className="ml-auto">{entry.actor}</span>
                            </div>
                          ))}
                        </div>
                        {expanded.resolution && <div className="text-[11px] text-emerald-300">Résolution : {expanded.resolution}</div>}
                        {playbook && (
                          <div className="rounded border border-slate-800 bg-slate-950/50 p-2">
                            <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-violet-300">Playbook de réponse · {playbook.title}</div>
                            <ol className="space-y-1">
                              {(playbook.steps || []).map((step: any) => (
                                <li key={step.step} className="text-[10px] text-slate-400">
                                  <span className="text-slate-300">{step.step}. {step.action}</span>
                                  {step.example && <span className="ml-1 font-mono text-sky-300">{step.example}</span>}
                                  {step.approval_required && <span className="ml-1 rounded bg-amber-600/20 px-1 text-[9px] text-amber-300">approbation requise</span>}
                                </li>
                              ))}
                            </ol>
                            <div className="mt-1 text-[9px] text-slate-500">{playbook.notice}</div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card space-y-2">
            <h2 className="text-sm font-semibold">Événements récents ({events.length})</h2>
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full text-left text-[11px]">
                <thead className="sticky top-0 border-b border-slate-800 bg-slate-900 text-[10px] uppercase tracking-wider text-slate-500">
                  <tr><th className="py-1.5">Type</th><th>Source</th><th>IP</th><th>Utilisateur</th><th>Message</th></tr>
                </thead>
                <tbody>
                  {events.map(e => (
                    <tr key={e.id} className="border-b border-slate-800/60">
                      <td className="py-1 text-sky-300">{e.event_type}</td>
                      <td className="text-slate-400">{e.source}</td>
                      <td className="font-mono text-slate-300">{e.source_ip || '—'}</td>
                      <td className="text-slate-300">{e.username || '—'}</td>
                      <td className="max-w-[260px] truncate text-slate-400" title={e.raw}>{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {events.length === 0 && <Empty text="Aucun événement importé." />}
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="card space-y-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold"><Upload className="h-4 w-4 text-sky-400" /> Ingestion de journaux</h2>
            <p className="text-[11px] text-slate-400">Formats syslog/sshd/sudo. 5 Mo max. Seules les lignes reconnues sont importées ; les autres sont comptées.</p>
            <input ref={logInput} type="file" accept=".log,.txt,.out,text/plain" className="block w-full text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-slate-200" />
            <button className="btn-ghost w-full" onClick={ingestLog} disabled={busy === 'ingest'}>{busy === 'ingest' ? 'Analyse…' : 'Importer et analyser'}</button>
            {ingestResult && (
              <div className="space-y-1 rounded border border-slate-800 p-2 text-[11px]">
                <div className="text-slate-300">{ingestResult.imported} importé(s), {ingestResult.skipped} ignoré(s) · gravité max <SeverityBadge value={ingestResult.worst_severity} /></div>
                {ingestResult.alerts_created > 0 && <div className="text-amber-300">{ingestResult.alerts_created} alerte(s), {ingestResult.incidents_created} incident(s) créés</div>}
                {(ingestResult.detections || []).map((d: any, idx: number) => (
                  <div key={idx} className="text-red-300">{d.rule}{d.source_ip ? ` · ${d.source_ip}` : ''}{d.count ? ` ×${d.count}` : ''}</div>
                ))}
              </div>
            )}
          </div>

          <div className="card space-y-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold"><FileText className="h-4 w-4 text-violet-400" /> Analyse YARA</h2>
            <div className="text-[11px] text-slate-400">
              {yara?.available
                ? <>Moteur {yara.engine_version} · {yara.rule_count} règles : <span className="text-slate-500">{yara.rules.join(', ')}</span></>
                : <span className="text-amber-300">{yara?.reason || 'Moteur indisponible'}</span>}
            </div>
            <input ref={yaraInput} type="file" className="block w-full text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-slate-200" />
            <button className="btn-ghost w-full" onClick={scanSample} disabled={!yara?.available || busy === 'yara'}>{busy === 'yara' ? 'Analyse…' : "Analyser l'échantillon"}</button>
            {yaraResult && (
              <div className="space-y-1 rounded border border-slate-800 p-2 text-[11px]">
                <div className={yaraResult.matched ? 'text-red-300' : 'text-emerald-300'}>
                  {yaraResult.matched ? `${yaraResult.matches.length} règle(s) déclenchée(s)` : 'Aucune règle déclenchée'} · {yaraResult.size} octets
                </div>
                <div className="break-all text-[9px] text-slate-500">SHA-256 {yaraResult.sha256}</div>
                {yaraResult.matches.map(m => (
                  <div key={m.rule} className="text-amber-300">{m.rule} · {m.meta.description || ''} ({m.meta.severity || 'n/a'})</div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
