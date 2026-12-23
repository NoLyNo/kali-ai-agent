import { useCallback, useEffect, useRef, useState } from 'react'
import { Boxes, Crosshair, FileJson, GitBranch, Network, ShieldCheck, Wrench } from 'lucide-react'
import { api, post, upload } from '../api'
import type { Section } from '../types'
import { Empty, ErrorBox, SeverityBadge, StatusBadge, fmtDate } from './common'

type SITab = 'overview' | 'sbom' | 'asm' | 'patches' | 'paths' | 'arch' | 'graph'

const TABS: Array<{ id: SITab; label: string; icon: typeof ShieldCheck }> = [
  { id: 'overview', label: 'Vue d’ensemble / Posture', icon: ShieldCheck },
  { id: 'sbom', label: 'SBOM Intelligence', icon: Boxes },
  { id: 'asm', label: 'Surface d’attaque', icon: Network },
  { id: 'patches', label: 'Correctifs', icon: Wrench },
  { id: 'paths', label: 'Chemins d’attaque', icon: GitBranch },
  { id: 'arch', label: 'Architecture', icon: Crosshair },
  { id: 'graph', label: 'Graphe de connaissances', icon: FileJson },
]

const INDICATOR_LABELS: Record<string, string> = {
  vulnerability: 'Vulnérabilités',
  configuration: 'Configuration',
  exposure: 'Exposition réseau',
  patch: 'Correctifs',
  access: 'Accès',
  monitoring: 'Supervision',
}

const SEV_MAP: Record<string, string> = { pass: 'ok', warn: 'potential', fail: 'failed' }

export default function SecurityIntelligence({ onNavigate }: { onNavigate?: (section: Section) => void }) {
  const [tab, setTab] = useState<SITab>('overview')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')

  const [posture, setPosture] = useState<any>(null)
  const [history, setHistory] = useState<any>(null)

  const [sboms, setSboms] = useState<any[]>([])
  const [sbomDetail, setSbomDetail] = useState<any>(null)
  const sbomInput = useRef<HTMLInputElement>(null)

  const [assets, setAssets] = useState<any[]>([])
  const [asmFindings, setAsmFindings] = useState<any[]>([])

  const [patches, setPatches] = useState<any[]>([])
  const [patchResults, setPatchResults] = useState<Record<string, any>>({})
  const [windows, setWindows] = useState<Record<string, string>>({})

  const [paths, setPaths] = useState<any[]>([])
  const [pathResult, setPathResult] = useState<any>(null)

  const [architecture, setArchitecture] = useState<any>(null)

  const [graphSearch, setGraphSearch] = useState('')
  const [graphNodes, setGraphNodes] = useState<any[]>([])
  const [graphNeighbors, setGraphNeighbors] = useState<any>(null)
  const [graphStats, setGraphStats] = useState<any>(null)

  const clear = () => { setError(''); setNotice('') }

  const loadPosture = useCallback(async () => {
    try {
      const [current, hist] = await Promise.all([api('/security-posture/current'), api('/security-posture/history')])
      setPosture(current)
      setHistory(hist)
    } catch (e: any) { setError(e.message) }
  }, [])

  const loadSboms = useCallback(async () => {
    try { setSboms(await api('/sbom')) } catch (e: any) { setError(e.message) }
  }, [])

  const loadAsm = useCallback(async () => {
    try {
      const [a, f] = await Promise.all([api('/attack-surface/assets'), api('/attack-surface/findings')])
      setAssets(a); setAsmFindings(f)
    } catch (e: any) { setError(e.message) }
  }, [])

  const loadPatches = useCallback(async () => {
    try { setPatches(await api('/patches')) } catch (e: any) { setError(e.message) }
  }, [])

  const loadPaths = useCallback(async () => {
    try { setPaths(await api('/attack-paths')) } catch (e: any) { setError(e.message) }
  }, [])

  const loadGraph = useCallback(async (query = '') => {
    try { setGraphNodes((await api(`/security-intelligence/graph/nodes?limit=60${query ? `&q=${encodeURIComponent(query)}` : ''}`)).nodes) }
    catch (e: any) { setError(e.message) }
  }, [])

  useEffect(() => {
    if (tab === 'overview') loadPosture()
    if (tab === 'sbom') loadSboms()
    if (tab === 'asm') loadAsm()
    if (tab === 'patches') loadPatches()
    if (tab === 'paths') loadPaths()
    if (tab === 'graph') loadGraph()
  }, [tab, loadPosture, loadSboms, loadAsm, loadPatches, loadPaths, loadGraph])

  async function act(key: string, fn: () => Promise<any>, message: string) {
    setBusy(key); clear()
    try { const res = await fn(); setNotice(message); return res }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function evaluatePosture() {
    const result = await act('evaluate', () => post('/security-posture/evaluate', {}), 'Posture évaluée.')
    if (result) await loadPosture()
  }

  async function importSbom() {
    const file = sbomInput.current?.files?.[0]
    if (!file) return
    await act('sbom-import', () => upload('/sbom/import', file), 'SBOM importé.')
    if (sbomInput.current) sbomInput.current.value = ''
    await loadSboms()
  }

  async function analyzeSbom(id: string) {
    const result = await act(`sbom-analyze-${id}`, () => post(`/sbom/${id}/analyze`, {}), 'SBOM analysé.')
    if (result) {
      setNotice(`SBOM analysé : ${result.vulnerable_findings} vulnérabilité(s), ${result.patch_findings} correctif(s) connu(s), ${result.components_without_version} composant(s) sans version.`)
      setSbomDetail(await api(`/sbom/${id}`))
    }
  }

  async function openSbom(id: string) {
    try { setSbomDetail(await api(`/sbom/${id}`)) } catch (e: any) { setError(e.message) }
  }

  async function analyzeAsm() {
    await act('asm', () => post('/attack-surface/analyze', { target: null }), 'Surface d’attaque analysée.')
    await loadAsm()
  }

  async function setAsmStatus(id: string, status: string) {
    await act(`asm-${id}`, () => api(`/attack-surface/findings/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }), 'Statut mis à jour.')
    await loadAsm()
  }

  async function identifyPatches() {
    const result = await act('identify', () => post('/patches/identify', { target: null }), 'Correctifs identifiés.')
    if (result) setNotice(`Correctifs : ${result.created} nouveau(x), ${result.updated} mis à jour, ${result.open_candidates} en attente.`)
    await loadPatches()
  }

  async function patchAction(id: string, action: string) {
    let result: any
    if (action === 'plan') result = await act(`plan-${id}`, () => post(`/patches/${id}/plan`, { maintenance_window: windows[id] || null }), 'Plan de correctif créé.')
    if (action === 'approve') result = await act(`approve-${id}`, () => post(`/patches/${id}/approve`, {}), 'Correctif approuvé.')
    if (action === 'verify') result = await act(`verify-${id}`, () => post(`/patches/${id}/verify`, {}), 'Vérification exécutée.')
    if (result) setPatchResults(prev => ({ ...prev, [id]: result }))
    await loadPatches()
  }

  async function analyzePaths() {
    const result = await act('paths', () => post('/attack-paths/analyze', { target: null }), 'Chemins analysés.')
    if (result) setPathResult(result)
    await loadPaths()
  }

  async function compareArchitecture() {
    const result = await act('arch', () => post('/security-intelligence/architecture/compare', {}), 'Comparaison générée.')
    if (result?.data) setArchitecture(result.data)
    else if (result) setArchitecture(result)
  }

  async function rebuildGraph() {
    const result = await act('graph-rebuild', () => post('/security-intelligence/graph/rebuild', {}), 'Graphe reconstruit.')
    if (result) setGraphStats(result)
    await loadGraph(graphSearch)
  }

  async function openNeighbors(id: string) {
    try { setGraphNeighbors(await api(`/security-intelligence/graph/neighbors/${id}?depth=2`)) }
    catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-1.5">
        {TABS.map(t => {
          const Icon = t.icon
          return (
            <button key={t.id} onClick={() => { setTab(t.id); clear() }} className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs transition ${tab === t.id ? 'border border-sky-500/40 bg-sky-600/25 text-sky-200' : 'border border-slate-800 text-slate-300 hover:bg-slate-800/60'}`}>
              <Icon className="h-3.5 w-3.5" /> {t.label}
            </button>
          )
        })}
      </div>

      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200">{notice}</div>}

      {tab === 'overview' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">Posture de sécurité</h2>
              <p className="text-[11px] text-slate-500">Un indicateur sans données vaut null, jamais 0 · couverture affichée · date de collecte incluse.</p>
            </div>
            <button className="btn" onClick={evaluatePosture} disabled={busy === 'evaluate'}>{busy === 'evaluate' ? 'Évaluation…' : 'Évaluer maintenant'}</button>
          </div>

          {posture?.snapshot === null && <div className="card"><Empty text={posture.note} /></div>}
          {posture && posture.snapshot_id && (
            <>
              <div className="card flex flex-wrap items-center gap-4">
                <div className="text-4xl font-extrabold text-sky-300">{posture.global_score ?? 'n/a'}<span className="text-sm text-slate-500">/100</span></div>
                <div className="text-[11px] text-slate-400">
                  <div>Évaluée le {fmtDate(posture.created_at)} par {posture.evaluated_by}</div>
                  <div>Couverture : {(posture.coverage?.evaluated || []).join(', ')}</div>
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {Object.entries(posture.sub_scores || {}).map(([key, value]) => (
                  <div key={key} className="card">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-200">{INDICATOR_LABELS[key] || key}</span>
                      <span className="text-lg font-bold text-sky-300">{value === null ? 'n/a' : String(value)}</span>
                    </div>
                    <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-800">
                      <div className="h-full rounded-full bg-sky-500" style={{ width: `${value ?? 0}%` }} />
                    </div>
                    <div className="mt-1 text-[10px] text-slate-500">{posture.coverage?.not_evaluated?.[key] || 'évalué'}</div>
                  </div>
                ))}
              </div>
              {posture.weak_points?.length > 0 && (
                <div className="card text-xs">
                  <div className="mb-1 font-semibold text-slate-200">Points faibles</div>
                  {posture.weak_points.map((w: string, i: number) => <div key={i} className="text-amber-300">• {w}</div>)}
                </div>
              )}
            </>
          )}
          {history?.history?.length > 0 && (
            <div className="card text-xs">
              <div className="mb-1 font-semibold text-slate-200">Historique ({history.history.length}) · évolution {history.evolution ?? 'n/a'}</div>
              {history.history.slice(-8).map((h: any) => (
                <div key={h.snapshot_id} className="flex justify-between border-b border-slate-800/60 py-0.5 text-[10px] text-slate-400">
                  <span>{fmtDate(h.created_at)}</span><span className="text-sky-300">{h.global_score ?? 'n/a'}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === 'sbom' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center gap-2">
            <input ref={sbomInput} type="file" accept=".json,application/json" className="text-[11px] text-slate-400 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-slate-200" />
            <button className="btn-ghost" onClick={importSbom} disabled={busy === 'sbom-import'}>{busy === 'sbom-import' ? '…' : 'Importer (CycloneDX / SPDX)'}</button>
            <span className="text-[10px] text-slate-500">JSON texte uniquement · 5 Mo max</span>
          </div>
          <div className="card">
            <h3 className="mb-2 text-sm font-semibold">SBOM importés ({sboms.length})</h3>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-2">Nom</th><th>Format</th><th>Version spec</th><th>Composants</th><th>Importé le</th><th>Actions</th></tr></thead>
              <tbody>
                {sboms.map((s: any) => (
                  <tr key={s.id} className="border-b border-slate-800/60">
                    <td className="py-1.5 text-slate-200">{s.name}</td>
                    <td className="text-slate-400">{s.format}</td>
                    <td className="text-slate-400">{s.spec_version}</td>
                    <td className="text-slate-400">{s.components}</td>
                    <td className="text-[10px] text-slate-500">{fmtDate(s.created_at)}</td>
                    <td>
                      <div className="flex gap-1">
                        <button className="btn-ghost text-[10px]" onClick={() => openSbom(s.id)}>Détail</button>
                        <button className="btn-ghost text-[10px]" onClick={() => analyzeSbom(s.id)} disabled={busy === `sbom-analyze-${s.id}`}>Analyser</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {sboms.length === 0 && <Empty text="Aucun SBOM importé." />}
          </div>
          {sbomDetail && (
            <div className="card space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <h3 className="font-semibold">Détail · {sbomDetail.name} ({sbomDetail.format} {sbomDetail.spec_version})</h3>
                <button className="btn-ghost text-[10px]" onClick={() => setSbomDetail(null)}>Fermer</button>
              </div>
              <div className="text-[11px] text-slate-400">
                Composants affichés : {sbomDetail.components.length}/{sbomDetail.components_count} · findings : {JSON.stringify(sbomDetail.findings.counts)}
              </div>
              <div className="max-h-40 overflow-y-auto">
                {sbomDetail.components.map((c: any) => (
                  <div key={c.id} className="flex justify-between border-b border-slate-800/60 py-0.5 text-[10px] text-slate-400">
                    <span className="font-mono text-slate-300">{c.name} {c.version}</span>
                    <span>{c.license || '—'} · dépendances {c.depends_on}</span>
                  </div>
                ))}
              </div>
              <div className="max-h-40 space-y-1 overflow-y-auto">
                {sbomDetail.findings.items.map((f: any) => (
                  <div key={f.id} className="flex items-center gap-2 text-[10px]">
                    <SeverityBadge value={f.severity} />
                    <span className="text-red-300">{f.cve_id || 'sans CVE'}</span>
                    <span className="text-slate-400">{f.kind} · {f.details.component}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'asm' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Surface d’attaque</h2>
            <button className="btn" onClick={analyzeAsm} disabled={busy === 'asm'}>{busy === 'asm' ? 'Analyse…' : 'Analyser'}</button>
          </div>
          <div className="card">
            <h3 className="mb-2 text-sm font-semibold">Assets ({assets.length})</h3>
            <div className="max-h-40 overflow-y-auto text-xs">
              {assets.map((a: any) => (
                <div key={a.host_id} className="flex justify-between border-b border-slate-800/60 py-0.5">
                  <span className="font-mono text-sky-300">{a.ip}</span>
                  <span className="text-slate-500">{a.service_count} service(s) · {a.public_ip ? 'publique' : 'privée'} · {a.criticality}</span>
                </div>
              ))}
            </div>
          </div>
          <div className="card">
            <h3 className="mb-2 text-sm font-semibold">Constats ({asmFindings.length})</h3>
            <div className="max-h-64 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 border-b border-slate-800 bg-slate-900 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-1.5">IP</th><th>Type</th><th>Port</th><th>Gravité</th><th>Recommandation</th><th>Statut</th></tr></thead>
                <tbody>
                  {asmFindings.map((f: any) => (
                    <tr key={f.id} className="border-b border-slate-800/60 align-top">
                      <td className="py-1 text-slate-300">{f.ip}</td>
                      <td className="text-slate-400">{f.kind}</td>
                      <td className="text-slate-400">{f.port ?? '—'}</td>
                      <td><SeverityBadge value={f.severity} /></td>
                      <td className="max-w-[280px] truncate text-slate-400" title={f.recommendation}>{f.recommendation}</td>
                      <td>
                        <select className="rounded border border-slate-700 bg-slate-950 px-1 py-0.5 text-[10px]" value={f.status} onChange={e => setAsmStatus(f.id, e.target.value)}>
                          {['open', 'mitigated', 'accepted_risk', 'false_positive'].map(s => <option key={s} value={s}>{s}</option>)}
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {asmFindings.length === 0 && <Empty text="Aucun constat. Lancez une analyse." />}
            </div>
          </div>
        </div>
      )}

      {tab === 'patches' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Correctifs candidats ({patches.length})</h2>
            <button className="btn" onClick={identifyPatches} disabled={busy === 'identify'}>{busy === 'identify' ? '…' : 'Identifier'}</button>
          </div>
          <div className="card space-y-2">
            {patches.map((p: any) => (
              <div key={p.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-200">{p.product} · {p.current_version} → <b className="text-emerald-300">{p.fixed_version}</b></span>
                  <span className="flex items-center gap-2"><SeverityBadge value={p.risk_level} /><StatusBadge value={p.status === 'verified' ? 'ok' : p.status === 'approved' ? 'potential' : 'unverified'} /><span className="text-[10px] text-slate-500">{p.status}</span></span>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                  <span>CVE : {(p.cve_ids || []).join(', ') || '—'}</span>
                  <span>risque MAJ : {p.upgrade_risk}</span>
                  <span>{(p.dependencies || []).join(' · ')}</span>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5">
                  {p.status === 'identified' && (
                    <>
                      <input className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-200" placeholder="fenêtre (ex. 2099-01-01 02:00-04:00)" value={windows[p.id] || ''} onChange={e => setWindows({ ...windows, [p.id]: e.target.value })} />
                      <button className="btn-ghost text-[10px]" onClick={() => patchAction(p.id, 'plan')}>Planifier</button>
                    </>
                  )}
                  {p.status === 'planned' && <button className="btn-ghost text-[10px]" onClick={() => patchAction(p.id, 'approve')}>Approuver</button>}
                  {(p.status === 'approved' || p.status === 'applied') && <button className="btn-ghost text-[10px]" onClick={() => patchAction(p.id, 'verify')}>Vérifier</button>}
                </div>
                {patchResults[p.id] && (
                  <div className="mt-1 rounded bg-slate-950/60 p-2 text-[10px] text-slate-400">
                    {patchResults[p.id].verified !== undefined
                      ? <>Vérification : <span className={patchResults[p.id].verified ? 'text-emerald-300' : 'text-red-300'}>{patchResults[p.id].verified ? 'réussie' : 'échouée'}</span> · état {patchResults[p.id].service_state} · {patchResults[p.id].reason}</>
                      : <>Statut : {patchResults[p.id].status || 'ok'}{patchResults[p.id].approval_id ? ` · approbation ${String(patchResults[p.id].approval_id).slice(0, 8)}…` : ''}</>}
                  </div>
                )}
              </div>
            ))}
            {patches.length === 0 && <Empty text="Aucun correctif candidat. Lancez « Identifier »." />}
          </div>
        </div>
      )}

      {tab === 'paths' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Chemins d’attaque (hypothèses) ({paths.length})</h2>
            <button className="btn" onClick={analyzePaths} disabled={busy === 'paths'}>{busy === 'paths' ? 'Analyse…' : 'Analyser'}</button>
          </div>
          {pathResult && (
            <div className="card text-xs text-slate-400">
              Hôtes analysés {pathResult.hosts_analyzed} · liens {pathResult.edges} · chemins {pathResult.paths_found}
              {pathResult.not_determined?.length > 0 && <div className="text-amber-300">{pathResult.not_determined.join(' · ')}</div>}
              <div className="text-[10px] text-slate-500">{pathResult.note}</div>
            </div>
          )}
          <div className="card space-y-2">
            {paths.map((p: any) => (
              <details key={p.id} className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                  <span className="truncate text-slate-200">{p.title}</span>
                  <span className="flex items-center gap-2"><span className="font-mono text-[10px] text-sky-300">{p.technique}</span><StatusBadge value={p.hypothesis ? 'potential' : 'ok'} /><span className="text-[9px] text-slate-500">{p.hypothesis ? 'hypothèse' : 'constaté'}</span></span>
                </summary>
                <div className="mt-1 space-y-0.5 text-[10px] text-slate-400">
                  {(p.steps || []).map((step: string, i: number) => <div key={i}>{step}</div>)}
                  <div className="text-slate-500">Détection attendue : {p.detection_expected}</div>
                  <div className="text-slate-500">Score de chemin : {p.evidence?.path_score ?? 'n/a'} · résultat Purple : {p.purple_result}</div>
                </div>
              </details>
            ))}
            {paths.length === 0 && <Empty text="Aucun chemin enregistré. Lancez une analyse." />}
          </div>
        </div>
      )}

      {tab === 'arch' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Architecture actuelle vs recommandée</h2>
            <button className="btn" onClick={compareArchitecture} disabled={busy === 'arch'}>{busy === 'arch' ? 'Analyse…' : 'Comparer'}</button>
          </div>
          {!architecture ? <div className="card"><Empty text="Lancez la comparaison pour obtenir les recommandations basées sur l'inventaire réel." /></div> : (
            <>
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                <div className="card text-xs">
                  <h3 className="mb-1 font-semibold text-slate-200">Actuelle</h3>
                  {Object.entries(architecture.current).map(([key, value]) => (
                    <div key={key} className="flex justify-between border-b border-slate-800/60 py-0.5 text-[11px] text-slate-400">
                      <span>{key}</span><span className="max-w-[60%] truncate text-right text-slate-300" title={String(value)}>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</span>
                    </div>
                  ))}
                </div>
                <div className="card text-xs">
                  <h3 className="mb-1 font-semibold text-slate-200">Recommandée</h3>
                  <div className="space-y-1 text-[11px] text-slate-400">
                    <div>Zones : {Object.entries(architecture.recommended.zones).map(([z, members]: any) => `${z} (${members.length})`).join(' · ') || 'aucune'}</div>
                    {(architecture.recommended.rules || []).map((r: any, i: number) => <div key={i} className="font-mono text-[10px]">{r.from} → {r.to} : autoriser {r.allow} ; refuser {r.deny}</div>)}
                    <div>Accès admin : {architecture.recommended.admin_access}</div>
                    <div>DMZ : {architecture.recommended.dmz}</div>
                    <div>Zero Trust : {(architecture.recommended.zero_trust_principles || []).join(', ')}</div>
                  </div>
                </div>
              </div>
              <div className="card overflow-x-auto">
                <h3 className="mb-2 text-sm font-semibold">Comparaison</h3>
                <table className="w-full text-left text-[11px]">
                  <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500"><tr><th className="py-1.5">Aspect</th><th>Actuel</th><th>Recommandé</th><th>Bénéfice</th><th>Coût</th><th>Risque</th></tr></thead>
                  <tbody>
                    {(architecture.comparison || []).map((row: any, i: number) => (
                      <tr key={i} className="border-b border-slate-800/60 align-top">
                        <td className="py-1 font-semibold text-slate-200">{row.aspect}</td>
                        <td className="text-slate-400">{row.current}</td>
                        <td className="text-slate-400">{row.recommended}</td>
                        <td className="text-emerald-300">{row.benefit}</td>
                        <td className="text-slate-500">{row.cost}</td>
                        <td className="text-amber-300">{row.risk}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="card text-[11px] text-slate-400">
                <div className="font-semibold text-slate-200">Feuille de route</div>
                {(architecture.roadmap_steps || []).map((step: string, i: number) => <div key={i}>{step}</div>)}
                <div className="mt-1 text-[10px] text-slate-500">{architecture.evidence_basis} · {architecture.note}</div>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'graph' && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center gap-2">
            <input className="input max-w-[260px]" placeholder="Rechercher un nœud (CVE, IP, titre…)" value={graphSearch} onChange={e => setGraphSearch(e.target.value)} />
            <button className="btn-ghost" onClick={() => loadGraph(graphSearch)}>Rechercher</button>
            <button className="btn" onClick={rebuildGraph} disabled={busy === 'graph-rebuild'}>{busy === 'graph-rebuild' ? '…' : 'Reconstruire le graphe'}</button>
            {graphStats && <span className="text-[10px] text-slate-500">{graphStats.nodes_total} nœuds · {graphStats.edges_total} arêtes · {graphStats.nodes_created} créé(s)</span>}
          </div>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <div className="card max-h-80 overflow-y-auto">
              <h3 className="mb-2 text-sm font-semibold">Nœuds ({graphNodes.length})</h3>
              {graphNodes.map((n: any) => (
                <button key={n.id} onClick={() => openNeighbors(n.id)} className="flex w-full items-center justify-between border-b border-slate-800/60 py-1 text-left text-[11px] hover:text-sky-300">
                  <span className="truncate text-slate-300">{n.label}</span>
                  <span className="ml-2 shrink-0 rounded bg-slate-800 px-1.5 text-[9px] uppercase text-slate-400">{n.kind}</span>
                </button>
              ))}
              {graphNodes.length === 0 && <Empty text="Aucun nœud. Reconstruisez le graphe." />}
            </div>
            <div className="card max-h-80 overflow-y-auto">
              <h3 className="mb-2 text-sm font-semibold">Voisinage (profondeur 2)</h3>
              {!graphNeighbors ? <Empty text="Cliquez sur un nœud pour explorer son voisinage borné." /> : (
                <div className="space-y-1 text-[11px]">
                  <div className="text-sky-300">Départ : {graphNeighbors.start.label} ({graphNeighbors.start.kind})</div>
                  {graphNeighbors.nodes.filter((n: any) => n.id !== graphNeighbors.start.id).map((n: any) => (
                    <div key={n.id} className="flex items-center justify-between text-slate-400">
                      <span className="truncate">{n.label}</span><span className="rounded bg-slate-800 px-1.5 text-[9px] uppercase">{n.kind}</span>
                    </div>
                  ))}
                  <div className="text-[10px] text-slate-500">{graphNeighbors.edges.length} arête(s) · {graphNeighbors.truncated ? 'tronqué (limite atteinte)' : 'complet dans la limite'}</div>
                </div>
              )}
            </div>
          </div>
          {onNavigate && (
            <div className="text-[11px] text-slate-500">
              Sections complémentaires : <button className="text-sky-400 hover:underline" onClick={() => onNavigate('vulnerabilities')}>CVE / Vulnérabilités</button> · <button className="text-sky-400 hover:underline" onClick={() => onNavigate('assessments')}>Red / Blue / Purple</button> · <button className="text-sky-400 hover:underline" onClick={() => onNavigate('configs')}>Configurations</button> · <button className="text-sky-400 hover:underline" onClick={() => onNavigate('reports')}>Rapports</button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
