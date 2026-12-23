import { useCallback, useEffect, useMemo, useState } from 'react'
import { Download, FileText, ShieldAlert } from 'lucide-react'
import { api, patch, post } from '../api'
import type { Finding } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'

const TABS = [
  { id: 'cve', label: 'CVE Intelligence' },
  { id: 'findings', label: 'Vulnerability Management' },
  { id: 'risk', label: 'Risk Prioritization' },
  { id: 'recommendations', label: 'AI Recommendations' },
  { id: 'remediation', label: 'Remediation Center' },
  { id: 'reports', label: 'Reports' },
] as const

type TabId = (typeof TABS)[number]['id']

const STATUS_MAP: Record<string, string> = { pass: 'ok', warn: 'potential', fail: 'failed' }
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const FINDING_STATUSES = ['potential', 'unverified', 'confirmed', 'false_positive', 'accepted_risk', 'remediated']

function downloadBlob(content: string, filename: string, mime: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export default function Vulnerabilities() {
  const [tab, setTab] = useState<TabId>('cve')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  // CVE Intelligence
  const [filters, setFilters] = useState({ q: '', product: '', severity: '', kev: '', published_after: '' })
  const [cveSearch, setCveSearch] = useState<any>(null)
  const [cveDetail, setCveDetail] = useState<any>(null)
  const [sources, setSources] = useState<any>(null)

  // Findings
  const [findings, setFindings] = useState<Finding[]>([])
  const [summary, setSummary] = useState<any>(null)
  const [selected, setSelected] = useState<Finding | null>(null)
  const [history, setHistory] = useState<any>(null)
  const [reviewStatus, setReviewStatus] = useState('potential')
  const [proof, setProof] = useState('')
  const [tool, setTool] = useState('')
  const [note, setNote] = useState('')
  const [verifyPassed, setVerifyPassed] = useState(false)

  // Risk
  const [prioritized, setPrioritized] = useState<any>(null)

  // Recommendations
  const [recommendations, setRecommendations] = useState<any[]>([])

  // Remediation
  const [plans, setPlans] = useState<any[]>([])
  const [planFinding, setPlanFinding] = useState('')
  const [planResult, setPlanResult] = useState<any>(null)
  const [approvalJustification, setApprovalJustification] = useState('Fenêtre de maintenance validée par l’administrateur')

  // Reports
  const [reportBusy, setReportBusy] = useState('')

  const clear = () => { setError(''); setNotice('') }

  const loadFindings = useCallback(async () => {
    try {
      const [list, sum] = await Promise.all([api<Finding[]>('/vulnerabilities'), api('/vulnerabilities/summary')])
      setFindings(list)
      setSummary(sum)
      setError('')
    } catch (e: any) { setError(e.message) }
  }, [])

  useEffect(() => {
    if (tab === 'findings') loadFindings()
    if (tab === 'cve' && sources === null) api('/cves/sources/status').then(setSources).catch((e: any) => setError(e.message))
    if (tab === 'risk') api('/vulnerabilities/prioritized?limit=100').then(setPrioritized).catch((e: any) => setError(e.message))
    if (tab === 'recommendations') api('/recommendations').then(setRecommendations).catch((e: any) => setError(e.message))
    if (tab === 'remediation') {
      api('/remediation/plans').then(setPlans).catch((e: any) => setError(e.message))
      if (findings.length === 0) api<Finding[]>('/vulnerabilities').then(setFindings).catch(() => {})
    }
  }, [tab, sources, loadFindings, findings.length])

  async function searchCves(e?: React.FormEvent) {
    e?.preventDefault()
    clear()
    const params = new URLSearchParams()
    Object.entries(filters).forEach(([key, value]) => { if (value) params.set(key === 'kev' ? 'kev' : key, value) })
    try { setCveSearch(await api(`/cves/search?${params.toString()}`)); setCveDetail(null) }
    catch (err: any) { setError(`${err.code || ''} ${err.message}`.trim()) }
  }

  async function openFinding(f: Finding) {
    setSelected(f); setReviewStatus(f.status); setHistory(null); setProof(''); setTool(''); setNote(''); setVerifyPassed(false)
    try { setHistory(await api(`/vulnerabilities/${f.id}/history`)) } catch { /* informative */ }
  }

  async function saveReview() {
    if (!selected) return
    clear()
    try {
      const evidence: Record<string, any> = {}
      if (reviewStatus === 'confirmed') { evidence.proof = proof; evidence.tool = tool }
      if (reviewStatus === 'remediated') evidence.verification = { passed: verifyPassed, method: 'manual_review' }
      await patch(`/vulnerabilities/${selected.id}/status`, { status: reviewStatus, evidence, note })
      setNotice('Décision enregistrée et auditée.')
      setSelected(null)
      await loadFindings()
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
  }

  async function createPlan() {
    if (!planFinding) { setError('Sélectionnez un finding.'); return }
    clear()
    try { setPlanResult(await post('/remediation/plan', { finding_id: planFinding })); setPlans(await api('/remediation/plans')) }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
  }

  async function planAction(planId: string, action: string, extra: Record<string, unknown> = {}) {
    clear()
    try {
      const path = action === 'approve' ? `/remediation/${planId}/approve` : `/remediation/${planId}/${action}`
      const body = action === 'approve' ? { decision: extra.decision, justification: approvalJustification } : {}
      const res = await post(path, body)
      setNotice(`${action} : ${res.plan_status || res.status || 'ok'}${res.verification ? ` · vérification ${res.verification.passed ? 'réussie' : 'échouée'}` : ''}`)
      setPlans(await api('/remediation/plans'))
    } catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
  }

  async function generateReport(format: 'html' | 'pdf') {
    setReportBusy(format); clear()
    try {
      const created = await post('/reports', { title: 'Rapport vulnérabilités', report_type: 'vulnerability', format })
      const resp = await fetch(`/api/v1/reports/${created.id}/download`, { headers: { Authorization: `Bearer ${localStorage.getItem('kali_token') || ''}` } })
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `rapport_vulnerabilites_${created.id}.${format}`
      document.body.appendChild(a); a.click(); a.remove()
      URL.revokeObjectURL(url)
      setNotice(`Rapport ${format.toUpperCase()} généré et téléchargé.`)
    } catch (e: any) { setError(e.message) }
    finally { setReportBusy('') }
  }

  async function exportJson() {
    clear()
    try {
      const [sum, prio] = await Promise.all([api('/vulnerabilities/summary'), api('/vulnerabilities/prioritized?limit=200')])
      downloadBlob(JSON.stringify({ exported_at: new Date().toISOString(), summary: sum, prioritized: prio }, null, 2), 'vulnerabilites.json', 'application/json')
      setNotice('Export JSON téléchargé.')
    } catch (e: any) { setError(e.message) }
  }

  const findingsForSelect = useMemo(() => findings.slice(0, 200), [findings])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-1.5">
        {TABS.map(t => (
          <button key={t.id} onClick={() => { setTab(t.id); clear() }} className={`rounded-lg px-3 py-1.5 text-xs transition ${tab === t.id ? 'bg-sky-600/25 text-sky-200 border border-sky-500/40' : 'border border-slate-800 text-slate-300 hover:bg-slate-800/60'}`}>
            {t.label}
          </button>
        ))}
      </div>

      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      {tab === 'cve' && (
        <div className="space-y-4">
          <form onSubmit={searchCves} className="card grid grid-cols-1 gap-2 md:grid-cols-6">
            <input className="input md:col-span-2" placeholder="CVE, mot-clé…" value={filters.q} onChange={e => setFilters({ ...filters, q: e.target.value })} />
            <input className="input" placeholder="Produit" value={filters.product} onChange={e => setFilters({ ...filters, product: e.target.value })} />
            <select className="input" value={filters.severity} onChange={e => setFilters({ ...filters, severity: e.target.value })}>
              <option value="">Gravité</option>
              {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <select className="input" value={filters.kev} onChange={e => setFilters({ ...filters, kev: e.target.value })}>
              <option value="">KEV</option><option value="true">KEV uniquement</option><option value="false">Non KEV</option>
            </select>
            <button className="btn">Rechercher</button>
          </form>

          {sources && (
            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Sources CVE</h3>
              <div className="grid grid-cols-2 gap-2 text-[11px] md:grid-cols-3">
                {sources.sources.map((s: any) => (
                  <div key={s.name} className="flex items-center justify-between rounded border border-slate-800 px-2 py-1">
                    <span className="text-slate-300">{s.name}{s.requires_key ? ' (clé)' : ''}</span>
                    <span className="flex items-center gap-1">
                      {s.stale ? <span className="text-amber-300">périmé</span> : <span className="text-emerald-300">à jour</span>}
                      <StatusBadge value={s.last_status === 'ok' ? 'ok' : s.last_status === 'never' ? 'unverified' : 'failed'} />
                    </span>
                  </div>
                ))}
              </div>
              <p className="mt-2 text-[10px] text-slate-500">{sources.note}</p>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <div className="card overflow-x-auto">
              <h3 className="mb-2 text-sm font-semibold">Résultats {cveSearch ? `(${cveSearch.total})` : ''}</h3>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-2">CVE</th><th>Gravité</th><th>KEV</th><th>Source</th><th></th></tr></thead>
                <tbody>
                  {(cveSearch?.results || []).map((c: any) => (
                    <tr key={c.cve_id} className="border-b border-slate-800/60">
                      <td className="max-w-[220px] truncate py-1.5 font-mono text-sky-300" title={c.description}>{c.cve_id}</td>
                      <td><SeverityBadge value={c.cvss_score >= 9 ? 'critical' : c.cvss_score >= 7 ? 'high' : c.cvss_score >= 4 ? 'medium' : 'low'} /><span className="ml-1 text-slate-500">{c.cvss_score ?? '—'}</span></td>
                      <td>{c.kev ? 'OUI' : 'Non'}</td>
                      <td className="text-slate-400">{c.source}</td>
                      <td><button className="btn-ghost text-[10px]" onClick={() => api(`/cves/${c.cve_id}`).then(setCveDetail).catch((e: any) => setError(e.message))}>Détail</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!cveSearch && <Empty text="Lancez une recherche." />}
              {cveSearch && cveSearch.results.length === 0 && <Empty text="Aucune CVE ne correspond aux filtres." />}
            </div>

            <div className="card">
              <h3 className="mb-2 text-sm font-semibold">Détail CVE</h3>
              {!cveDetail ? <Empty text="Sélectionnez une CVE." /> : (
                <div className="space-y-2 text-xs">
                  <div className="font-mono text-sm text-sky-300">{cveDetail.cve_id}</div>
                  <p className="text-slate-300">{cveDetail.description}</p>
                  <div className="grid grid-cols-2 gap-1 text-[11px] text-slate-400">
                    <span>CVSS : <b className="text-slate-200">{cveDetail.cvss_score ?? '—'}</b></span>
                    <span>EPSS : <b className="text-slate-200">{cveDetail.epss_score ?? '—'}</b></span>
                    <span>KEV : <b className="text-slate-200">{cveDetail.kev ? 'OUI' : 'Non'}</b></span>
                    <span>Source : <b className="text-slate-200">{cveDetail.source}</b></span>
                    <span>Publiée : {fmtDate(cveDetail.published)}</span>
                    <span>Âge données : {cveDetail.data_age_days ?? '?'} j</span>
                    <span>Findings liés : {cveDetail.linked_findings}</span>
                  </div>
                  {cveDetail.affected_cpe?.length > 0 && <div className="text-[10px] text-slate-500">CPE : {cveDetail.affected_cpe.slice(0, 6).join(', ')}</div>}
                  {cveDetail.affected_versions?.length > 0 && <div className="text-[10px] text-slate-500">Versions affectées : {cveDetail.affected_versions.join(', ')}</div>}
                  {cveDetail.fixed_versions?.length > 0 && <div className="text-[10px] text-emerald-300">Versions corrigées : {cveDetail.fixed_versions.join(', ')}</div>}
                  {cveDetail.reference_urls?.length > 0 && (
                    <div className="text-[10px]">
                      Références : {cveDetail.reference_urls.slice(0, 3).map((u: string, i: number) => <a key={i} href={u} target="_blank" rel="noreferrer" className="mr-2 text-sky-400 hover:underline">{u.slice(0, 48)}…</a>)}
                    </div>
                  )}
                  <p className="rounded bg-slate-950/60 p-2 text-[10px] text-slate-400">{cveDetail.mitigation}</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === 'findings' && (
        <div className="space-y-4">
          {summary && (
            <div className="card flex flex-wrap gap-3 text-xs">
              <span className="text-slate-400">Total : <b className="text-slate-200">{summary.total}</b></span>
              <span className="text-slate-400">KEV : <b className="text-red-300">{summary.kev_total}</b></span>
              <span className="text-slate-400">À revoir : <b className="text-amber-300">{summary.needs_review}</b></span>
              <span className="text-slate-400">Risque accepté : <b className="text-slate-200">{summary.accepted_risk}</b></span>
              <span className="text-slate-400">Corrigées : <b className="text-emerald-300">{summary.remediated}</b></span>
              <span className={summary.data_freshness.stale ? 'text-amber-300' : 'text-emerald-300'}>Base CVE : {summary.data_freshness.age_days ?? '?'} j</span>
            </div>
          )}
          <div className="card overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">IP</th><th>Titre</th><th>Sévérité</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Statut</th><th>Source</th><th></th></tr>
              </thead>
              <tbody>
                {findings.map(f => (
                  <tr key={f.id} className="border-b border-slate-800/60">
                    <td className="py-2 font-mono text-sky-300">{f.ip || '—'}</td>
                    <td className="max-w-xs truncate" title={f.title}>{f.title}</td>
                    <td><SeverityBadge value={f.severity} /></td>
                    <td>{f.cvss_score ?? '—'}</td>
                    <td>{f.epss_score ?? '—'}</td>
                    <td>{f.kev ? 'OUI' : 'Non'}</td>
                    <td><StatusBadge value={f.status === 'remediated' ? 'ok' : f.status === 'accepted_risk' ? 'unverified' : f.status} /><span className="ml-1 text-[9px] text-slate-500">{f.status}</span></td>
                    <td>{f.source}</td>
                    <td><button className="btn-ghost" onClick={() => openFinding(f)}>Vérifier</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {findings.length === 0 && <Empty text="Aucun finding. Importez des CVE puis corrélez." />}
          </div>

          {selected && (
            <div className="card max-w-2xl space-y-3 border-sky-500/40">
              <h3 className="text-sm font-semibold">Revue de vérification — {selected.title}</h3>
              <p className="text-xs text-slate-400">Une correspondance de bannière ne peut jamais produire un statut « confirmed » sans preuve d'outil vérifiable.</p>
              {history?.history?.length > 0 && (
                <div className="rounded border border-slate-800 bg-slate-950/50 p-2 text-[10px] text-slate-400">
                  {history.history.map((h: any, i: number) => (
                    <div key={i}>{fmtDate(h.at)} · {h.action} · {h.actor}{h.details?.status ? ` → ${h.details.status}` : ''}</div>
                  ))}
                </div>
              )}
              <select className="input" value={reviewStatus} onChange={e => setReviewStatus(e.target.value)}>
                {FINDING_STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
              </select>
              {reviewStatus === 'confirmed' && (
                <div className="space-y-2">
                  <input className="input" placeholder="Outil ayant produit la preuve (ex. nmap_nse)" value={tool} onChange={e => setTool(e.target.value)} />
                  <textarea className="input" rows={2} placeholder="Preuve vérifiable (sortie d'outil)" value={proof} onChange={e => setProof(e.target.value)} />
                </div>
              )}
              {reviewStatus === 'remediated' && (
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input type="checkbox" checked={verifyPassed} onChange={e => setVerifyPassed(e.target.checked)} /> Vérification post-correction réussie
                </label>
              )}
              {(reviewStatus === 'accepted_risk' || reviewStatus === 'false_positive') && (
                <input className="input" placeholder="Justification obligatoire pour le risque accepté" value={note} onChange={e => setNote(e.target.value)} />
              )}
              <div className="flex gap-2">
                <button className="btn" onClick={saveReview}>Enregistrer</button>
                <button className="btn-ghost" onClick={() => setSelected(null)}>Annuler</button>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'risk' && (
        <div className="space-y-4">
          {prioritized && (
            <div className="card flex flex-wrap gap-3 text-xs text-slate-400">
              <span>Findings : <b className="text-slate-200">{prioritized.total_findings}</b></span>
              <span>Exclus (faux positifs) : <b className="text-slate-200">{prioritized.excluded}</b></span>
              <span>Données manquantes : <b className="text-amber-300">{prioritized.with_missing_data}</b></span>
              {Object.entries(prioritized.bands).map(([band, count]) => <span key={band}>{band} : <b className="text-slate-200">{String(count)}</b></span>)}
            </div>
          )}
          <div className="card space-y-2">
            <h3 className="text-sm font-semibold">Risques priorisés</h3>
            {(prioritized?.findings || []).map((f: any) => (
              <details key={f.finding_id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                  <span className="truncate text-slate-200">{f.band} · {f.title}</span>
                  <span className="flex items-center gap-2"><SeverityBadge value={f.severity} /><b className="text-sky-300">{f.score}</b></span>
                </summary>
                <div className="mt-2 space-y-1 text-[11px]">
                  <div className="text-slate-400">{f.host_ip} · {f.cve_id || 'sans CVE'} · statut {f.status}</div>
                  <table className="w-full text-left text-[10px]">
                    <thead className="text-slate-500"><tr><th>Facteur</th><th>Valeur</th><th>Poids</th><th>Contribution</th><th>Explication</th></tr></thead>
                    <tbody>
                      {f.factors.map((factor: any, i: number) => (
                        <tr key={i} className="border-t border-slate-800/60">
                          <td className="py-0.5 text-slate-300">{factor.name}</td>
                          <td className="text-slate-400">{String(factor.value)}</td>
                          <td className="text-slate-500">{factor.weight}</td>
                          <td className="text-sky-300">{factor.contribution}</td>
                          <td className="text-slate-500">{factor.explanation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {f.missing_factors.length > 0 && <div className="text-amber-300">Données manquantes : {f.missing_factors.join(' · ')}</div>}
                </div>
              </details>
            ))}
            {prioritized && prioritized.findings.length === 0 && <Empty text="Aucun finding à prioriser." />}
          </div>
        </div>
      )}

      {tab === 'recommendations' && (
        <div className="card space-y-2">
          <h3 className="text-sm font-semibold">Recommandations IA ({recommendations.length})</h3>
          {recommendations.map(r => (
            <details key={r.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
              <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                <span className="truncate text-slate-200">{r.priority} · {r.title}</span>
                <span className="flex items-center gap-2"><SeverityBadge value={r.severity} />{r.approved ? <StatusBadge value="ok" /> : <button className="btn-ghost text-[10px]" onClick={async (e) => { e.preventDefault(); try { await post(`/recommendations/${r.id}/approve`, {}); setRecommendations(await api('/recommendations')); setNotice('Recommandation approuvée.') } catch (err: any) { setError(err.message) } }}>Approuver</button>}</span>
              </summary>
              <div className="mt-2 space-y-1 text-[11px] text-slate-400">
                <div>{r.solution}</div>
                <div><span className="text-slate-500">Impact :</span> {r.potential_impact}</div>
                <div><span className="text-slate-500">Retour arrière :</span> {r.rollback_procedure}</div>
                {r.sources?.length > 0 && <div className="text-slate-500">Sources : {r.sources.join(' · ')}</div>}
              </div>
            </details>
          ))}
          {recommendations.length === 0 && <Empty text="Aucune recommandation. Lancez une corrélation." />}
        </div>
      )}

      {tab === 'remediation' && (
        <div className="space-y-4">
          <div className="card space-y-2">
            <h3 className="text-sm font-semibold">Créer un plan de remédiation</h3>
            <div className="flex flex-wrap gap-2">
              <select className="input max-w-md" value={planFinding} onChange={e => setPlanFinding(e.target.value)}>
                <option value="">Sélectionner un finding…</option>
                {findingsForSelect.map(f => <option key={f.id} value={f.id}>{f.severity} · {f.title.slice(0, 80)}</option>)}
              </select>
              <button className="btn" onClick={createPlan}>Créer le plan</button>
            </div>
            {planResult && (
              <div className="space-y-1 rounded border border-slate-800 p-2 text-[11px] text-slate-400">
                <div className="text-slate-200">{planResult.problem}</div>
                <div>{planResult.recommended_solution}</div>
                <div>Source officielle : {planResult.official_source ? <a className="text-sky-400" href={planResult.official_source} target="_blank" rel="noreferrer">{planResult.official_source}</a> : <span className="text-amber-300">aucune (aucune commande fournie)</span>}</div>
                <div>Commandes vérifiées : {planResult.commands_verified ? 'oui' : <span className="text-amber-300">non</span>}</div>
                <div>Retour arrière : {planResult.rollback_procedure}</div>
              </div>
            )}
          </div>

          <div className="card space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold">Plans ({plans.length})</h3>
              <input className="input max-w-md" value={approvalJustification} onChange={e => setApprovalJustification(e.target.value)} placeholder="Justification d'approbation" />
            </div>
            {plans.map((p: any) => (
              <div key={p.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-200">{p.priority} · {p.problem?.slice(0, 110)}</span>
                  <StatusBadge value={p.status === 'approved' || p.status === 'completed' ? 'ok' : p.status === 'failed' || p.status === 'rejected' ? 'failed' : 'potential'} />
                  <span className="text-[10px] text-slate-500">{p.status}</span>
                </div>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {p.status === 'draft' && (
                    <>
                      <button className="btn-ghost text-[10px]" onClick={() => planAction(p.id, 'approve', { decision: 'approve' })}>Approuver</button>
                      <button className="btn-ghost text-[10px]" onClick={() => planAction(p.id, 'approve', { decision: 'reject' })}>Rejeter</button>
                    </>
                  )}
                  {p.status === 'approved' && <button className="btn-ghost text-[10px]" onClick={() => planAction(p.id, 'execute')}>Exécuter + vérifier</button>}
                  <button className="btn-ghost text-[10px]" onClick={() => planAction(p.id, 'verify')}>Vérifier</button>
                </div>
              </div>
            ))}
            {plans.length === 0 && <Empty text="Aucun plan de remédiation." />}
          </div>
        </div>
      )}

      {tab === 'reports' && (
        <div className="card space-y-3">
          <h3 className="flex items-center gap-2 text-sm font-semibold"><FileText className="h-4 w-4 text-sky-400" /> Rapports vulnérabilités</h3>
          <p className="text-xs text-slate-400">Rapport global HTML/PDF généré depuis les données réelles, ou export JSON structuré (synthèse + priorisation).</p>
          <div className="flex flex-wrap gap-2">
            <button className="btn flex items-center gap-1" disabled={!!reportBusy} onClick={() => generateReport('html')}><Download className="h-3.5 w-3.5" />{reportBusy === 'html' ? '…' : 'Rapport HTML'}</button>
            <button className="btn-ghost flex items-center gap-1" disabled={!!reportBusy} onClick={() => generateReport('pdf')}><Download className="h-3.5 w-3.5" />{reportBusy === 'pdf' ? '…' : 'Rapport PDF'}</button>
            <button className="btn-ghost flex items-center gap-1" onClick={exportJson}><Download className="h-3.5 w-3.5" />Export JSON</button>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-500"><ShieldAlert className="h-3.5 w-3.5 text-amber-400" /> Les rapports par équipement/réseau sont disponibles via la section Rapports et l'API (/reports).</div>
        </div>
      )}
    </div>
  )
}
