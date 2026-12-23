import { useCallback, useEffect, useState } from 'react'
import { Crosshair, Eye, Radar, ShieldCheck, Siren } from 'lucide-react'
import { api, post } from '../api'
import type { BaselineResult, CaptureResult, LynisResult, PlatformAudit, PurpleMetrics, PurpleResult, RedTeamResult } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge } from './common'

const STATUS_MAP: Record<string, string> = { pass: 'ok', warn: 'potential', fail: 'failed' }
const RESULT_MAP: Record<string, string> = { detected: 'ok', missed: 'failed', not_tested: 'unverified' }

function useAction() {
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  async function run<T>(key: string, fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(key); setError('')
    try { return await fn() }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }
  return { busy, error, run, setError }
}

// ── Phase 1 ──
function PlatformCard() {
  const [audit, setAudit] = useState<PlatformAudit | null>(null)
  const { busy, error, run } = useAction()
  const launch = () => run('audit', async () => setAudit(await api<PlatformAudit>('/platform/security-audit')))

  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><ShieldCheck className="h-4 w-4 text-emerald-400" /> Phase 1 · Sécurité de la plateforme</h2>
        <button className="btn" onClick={launch} disabled={!!busy}>{busy ? 'Audit…' : "Lancer l'audit"}</button>
      </div>
      <p className="text-xs text-slate-400">
        Authentification, RBAC, secrets, validation des arguments, dépendances et journal d'audit. Refus de démarrer avec un
        <span className="font-mono"> JWT_SECRET </span> d'exemple · limite de tentatives de connexion · chaque constat est classé par gravité avec preuve.
      </p>
      <ErrorBox error={error} />
      {audit && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Gravité globale :</span><SeverityBadge value={audit.global_severity} />
            <span className="text-slate-500">{audit.checks_total} contrôles ·</span>
            {Object.entries(audit.counts).filter(([, v]) => v > 0).map(([sev, v]) => (
              <span key={sev} className="text-slate-400">{sev}={v}</span>
            ))}
          </div>
          <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
            {audit.checks.map(c => (
              <div key={c.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">{c.title}</span>
                  <span className="flex items-center gap-1.5"><SeverityBadge value={c.severity} /><StatusBadge value={STATUS_MAP[c.status] || c.status} /></span>
                </div>
                <div className="mt-1 text-[11px] text-slate-400">{c.proof}</div>
                {c.remediation && <div className="mt-1 text-[11px] text-amber-300">Correction : {c.remediation}</div>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

// ── Phase 2 ──
function RedTeamCard() {
  const [target, setTarget] = useState('127.0.0.1')
  const [deep, setDeep] = useState(false)
  const [result, setResult] = useState<RedTeamResult | null>(null)
  const { busy, error, run } = useAction()
  const launch = () => run('red', async () => setResult(await post<RedTeamResult>('/redteam/run', { target, deep })))

  return (
    <div className="card space-y-3">
      <h2 className="flex items-center gap-2 text-sm font-semibold"><Crosshair className="h-4 w-4 text-red-400" /> Phase 2 · Red Team (non destructif)</h2>
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-[180px] flex-1">
          <label className="mb-1 block text-xs text-slate-400">Cible autorisée</label>
          <input className="input" value={target} onChange={e => setTarget(e.target.value)} />
        </div>
        <label className="flex items-center gap-2 pb-2 text-xs text-slate-400">
          <input type="checkbox" checked={deep} onChange={e => setDeep(e.target.checked)} /> Exposition web (whatweb/nikto)
        </label>
        <button className="btn" onClick={launch} disabled={!!busy}>{busy ? 'Analyse…' : 'Lancer'}</button>
      </div>
      <ErrorBox error={error} />
      {result && (
        <div className="space-y-2 text-xs">
          <div className="text-slate-400">Découverte : <span className="text-sky-300">{result.discovery.tool_used || 'aucun outil disponible'}</span> · {result.discovery.hosts.length} hôte(s)</div>
          {result.scan.map((s, i) => (
            <div key={i} className="rounded border border-slate-800 px-2 py-1.5">
              <span className="font-mono text-sky-300">{s.target}</span>{' '}
              {s.status === 'ok' ? <span className="text-slate-400">{s.tool} · {s.services_found} service(s)</span> : <span className="text-red-300">{s.status}: {s.error}</span>}
            </div>
          ))}
          {result.exposure.map((e, i) => (
            <div key={i} className="rounded border border-slate-800 px-2 py-1.5 text-[11px]">
              <span className="font-mono text-sky-300">{e.tool}</span> {e.target} → <StatusBadge value={e.status === 'ok' ? 'ok' : e.status} />
              {e.error && <span className="ml-1 text-red-300">{e.error}</span>}
            </div>
          ))}
          <div className="mt-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">Chemins d'attaque (hypothèses)</div>
          {result.attack_paths.length === 0 ? <Empty text="Aucun chemin déduit des constats." /> : result.attack_paths.map(p => (
            <div key={p.id} className="rounded border border-red-900/50 bg-red-950/20 px-2 py-1.5">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-semibold text-slate-200">{p.title}</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{p.technique}</span>
              </div>
              <div className="text-[10px] text-amber-300">Hypothèse théorique · non exploitée · résultat Purple : {p.purple_result}</div>
            </div>
          ))}
          <p className="text-[10px] text-slate-500">{result.notice}</p>
        </div>
      )}
    </div>
  )
}

// ── Phase 3 ──
function BlueTeamCard() {
  const [interfaces, setInterfaces] = useState<string[]>([])
  const [filters, setFilters] = useState<string[]>([])
  const [iface, setIface] = useState('')
  const [filter, setFilter] = useState('arp')
  const [baseline, setBaseline] = useState<BaselineResult | null>(null)
  const [capture, setCapture] = useState<CaptureResult | null>(null)
  const [lynis, setLynis] = useState<LynisResult | null>(null)
  const { busy, error, run } = useAction()

  useEffect(() => {
    api<{ interfaces: string[]; capture_filters: string[] }>('/blueteam/interfaces')
      .then(d => { setInterfaces(d.interfaces); setFilters(d.capture_filters); setIface(prev => prev || d.interfaces[0] || '') })
      .catch(() => {})
  }, [])

  const doBaseline = () => run('baseline', async () => setBaseline(await post<BaselineResult>('/blueteam/baseline', {})))
  const doLynis = () => run('lynis', async () => setLynis(await post<LynisResult>('/blueteam/lynis', {})))
  const doCapture = () =>
    run('capture', async () => setCapture(await post<CaptureResult>('/blueteam/capture', { interface: iface, capture_filter: filter, count: 30, duration: 10 })))

  return (
    <div className="card space-y-3">
      <h2 className="flex items-center gap-2 text-sm font-semibold"><Eye className="h-4 w-4 text-sky-400" /> Phase 3 · Blue Team</h2>
      <div className="flex flex-wrap gap-2">
        <button className="btn-ghost" disabled={!!busy} onClick={doBaseline}>Baseline d'inventaire</button>
        <button className="btn-ghost" disabled={!!busy} onClick={doLynis}>Durcissement (Lynis)</button>
      </div>
      <ErrorBox error={error} />

      {baseline && (
        <div className="rounded border border-slate-800 px-2 py-1.5 text-xs">
          <div className="text-slate-300">Inventaire : {baseline.current.hosts} hôte(s), {baseline.current.services} service(s) · {baseline.alerts_created} alerte(s)</div>
          {baseline.diff ? (
            <div className="mt-1 space-y-0.5 text-[11px]">
              {baseline.diff.new_hosts.length > 0 && <div className="text-red-300">Nouveaux hôtes : {baseline.diff.new_hosts.join(', ')}</div>}
              {baseline.diff.new_services.length > 0 && <div className="text-amber-300">Nouveaux ports : {baseline.diff.new_services.join(', ')}</div>}
              {baseline.diff.new_hosts.length === 0 && baseline.diff.new_services.length === 0 && <div className="text-emerald-300">Aucun changement par rapport à la baseline précédente.</div>}
            </div>
          ) : <div className="mt-1 text-[11px] text-slate-500">{baseline.note}</div>}
        </div>
      )}

      <div className="space-y-2 rounded border border-slate-800 p-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Détection sur capture réelle (tshark)</div>
        <div className="grid grid-cols-2 gap-2">
          <select className="input" value={iface} onChange={e => setIface(e.target.value)}>
            {interfaces.map(i => <option key={i} value={i}>{i}</option>)}
          </select>
          <select className="input" value={filter} onChange={e => setFilter(e.target.value)}>
            {filters.map(f => <option key={f} value={f}>{f}</option>)}
          </select>
        </div>
        <button className="btn-ghost w-full" disabled={!!busy} onClick={doCapture}>
          Capturer et analyser (10 s max)
        </button>
        {capture && (
          <div className="text-xs">
            <StatusBadge value={capture.status === 'ok' ? 'ok' : capture.status} />
            {capture.status === 'ok' ? (
              <div className="mt-1 space-y-1">
                <div className="text-slate-400">Filtre : <span className="font-mono">{capture.filter}</span> · {capture.packets} paquet(s)</div>
                {capture.anomalies && capture.anomalies.length > 0 ? capture.anomalies.map((a, i) => (
                  <div key={i} className="rounded bg-amber-950/40 px-2 py-1 text-[11px] text-amber-200"><SeverityBadge value={a.severity} /> {a.detail}</div>
                )) : <div className="text-[11px] text-emerald-300">{capture.summary}</div>}
              </div>
            ) : <div className="mt-1 text-[11px] text-red-300">{capture.error}</div>}
          </div>
        )}
      </div>

      {lynis && (
        <div className="rounded border border-slate-800 px-2 py-1.5 text-xs">
          <StatusBadge value={lynis.status === 'ok' ? 'ok' : lynis.status} />
          {lynis.status === 'ok' ? (
            <span className="ml-2 text-slate-300">Indice de durcissement : <span className="font-bold text-sky-300">{lynis.hardening_index ?? 'non extrait'}</span></span>
          ) : <span className="ml-2 text-[11px] text-red-300">{lynis.error}</span>}
        </div>
      )}
    </div>
  )
}

// ── Phase 4 + Phase 8 metrics ──
function duration(seconds: number | null): string {
  if (seconds === null || seconds === undefined) return 'n/a'
  if (seconds < 90) return `${Math.round(seconds)} s`
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`
  return `${(seconds / 3600).toFixed(1)} h`
}

function PurpleCard() {
  const [result, setResult] = useState<PurpleResult | null>(null)
  const [metrics, setMetrics] = useState<PurpleMetrics | null>(null)
  const { busy, error, run } = useAction()
  const launch = () =>
    run('purple', async () => {
      setResult(await post<PurpleResult>('/purple/evaluate', {}))
      setMetrics(await api<PurpleMetrics>('/purple/metrics'))
    })

  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Siren className="h-4 w-4 text-violet-400" /> Phase 4 · Purple Team</h2>
        <button className="btn" onClick={launch} disabled={!!busy}>{busy ? 'Évaluation…' : 'Évaluer'}</button>
      </div>
      <p className="text-xs text-slate-400">Pour chaque hypothèse Red Team : technique MITRE ATT&CK, détection Blue Team attendue et résultat réel (détecté, manqué, non testé).</p>
      <ErrorBox error={error} />
      {result && (
        <div className="space-y-2">
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="badge bg-emerald-600/20 text-emerald-300">détectés={result.summary.detected}</span>
            <span className="badge bg-red-600/20 text-red-300">manqués={result.summary.missed}</span>
            <span className="badge bg-slate-700/40 text-slate-300">non testés={result.summary.not_tested}</span>
            {result.detection && <span className="text-slate-500">{result.detection.rules_evaluated} règles exécutées, {result.detection.alerts_created} alerte(s) créée(s)</span>}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">Hypothèse</th><th>Technique</th><th>Détection attendue</th><th>Résultat</th><th>Alertes</th></tr>
              </thead>
              <tbody>
                {result.rows.map(r => (
                  <tr key={r.path_id} className="border-b border-slate-800/60">
                    <td className="max-w-[220px] truncate py-2" title={r.title}>{r.title}</td>
                    <td className="text-[10px] text-slate-300">
                      <div className="font-mono">{r.technique || '—'}</div>
                      {r.technique_name && <div className="text-[9px] text-slate-500">{r.technique_name}</div>}
                    </td>
                    <td className="max-w-[220px] truncate text-slate-400" title={r.detection_expected}>{r.detection_expected}</td>
                    <td><StatusBadge value={RESULT_MAP[r.result] || r.result} /></td>
                    <td className="text-slate-400">{r.matching_alerts.map(a => a.rule_id).join(', ') || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-[10px] text-slate-500">{result.notice}</p>
        </div>
      )}
      {metrics && (
        <div className="space-y-2 border-t border-slate-800 pt-2">
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="badge bg-sky-600/20 text-sky-300">Couverture {metrics.detection.coverage_pct ?? 'n/a'}%</span>
            <span className="badge bg-slate-700/40 text-slate-300">MTTD {duration(metrics.timing.mttd_seconds)}</span>
            <span className="badge bg-slate-700/40 text-slate-300">MTTR {duration(metrics.timing.mttr_seconds)}</span>
            <span className="badge bg-slate-700/40 text-slate-300">Précision alertes {metrics.quality.alert_accuracy_pct ?? 'n/a'}%</span>
            <span className="badge bg-slate-700/40 text-slate-300">FP findings {metrics.quality.false_positive_rate_findings_pct ?? 'n/a'}%</span>
          </div>
          {metrics.detection.techniques.length > 0 && (
            <div className="space-y-1">
              {metrics.detection.techniques.map(t => (
                <div key={t.technique} className="flex items-center gap-2 text-[10px]">
                  <span className="w-24 shrink-0 font-mono text-slate-400">{t.technique}</span>
                  <span className="w-40 shrink-0 truncate text-slate-500" title={t.name}>{t.name}</span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                    <div className="h-full rounded-full bg-violet-500" style={{ width: `${t.coverage_pct ?? 0}%` }} />
                  </div>
                  <span className="w-24 shrink-0 text-right text-slate-400">{t.coverage_pct ?? 'n/a'}% ({t.detected}/{t.detected + t.missed})</span>
                </div>
              ))}
            </div>
          )}
          {metrics.detection.gaps.length > 0 && (
            <div className="text-[10px] text-red-300">Écarts de détection : {metrics.detection.gaps.join(', ')}</div>
          )}
          <div className="text-[9px] text-slate-500">{metrics.detection.definition} {metrics.timing.definition}</div>
        </div>
      )}
    </div>
  )
}

export default function Assessments() {
  return (
    <div className="space-y-6">
      <PlatformCard />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <RedTeamCard />
        <BlueTeamCard />
      </div>
      <PurpleCard />
    </div>
  )
}
