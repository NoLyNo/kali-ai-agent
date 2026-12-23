import { useCallback, useEffect, useState } from 'react'
import { Archive, ShieldCheck, Undo2 } from 'lucide-react'
import { api, post } from '../api'
import type { ConfigVersion, ConfigVersions, Host, IntegrityResult } from '../types'
import { Empty, ErrorBox, StatusBadge, fmtDate } from './common'

interface DiffPayload {
  backup_id: string
  sha256: string
  diffs: Array<{ id: string; unified_diff: string; added_lines: number; removed_lines: number; anomalies: any[] }>
  explanations: Array<{ type: string; severity: string; line: string; explication: string; risque: string; recommandation: string }>
}

export default function ConfigCenter() {
  const [hosts, setHosts] = useState<Host[]>([])
  const [hostId, setHostId] = useState('')
  const [history, setHistory] = useState<ConfigVersions | null>(null)
  const [integrity, setIntegrity] = useState<Record<string, IntegrityResult>>({})
  const [diff, setDiff] = useState<DiffPayload | null>(null)
  const [justification, setJustification] = useState('')
  const [restoreInfo, setRestoreInfo] = useState<{ backup_id: string; approval_id?: string; message: string } | null>(null)
  const [approvalId, setApprovalId] = useState('')
  const [verifyBackupId, setVerifyBackupId] = useState('')
  const [verifyResult, setVerifyResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')

  useEffect(() => {
    api<Host[]>('/hosts').then(h => {
      setHosts(h)
      if (h.length > 0) setHostId(prev => prev || h[0].id)
    }).catch((e: any) => setError(e.message))
  }, [])

  const loadHistory = useCallback(async (id: string) => {
    if (!id) return
    try { setHistory(await api<ConfigVersions>(`/backups/hosts/${id}/versions`)); setError('') }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { loadHistory(hostId) }, [hostId, loadHistory])

  async function act(key: string, fn: () => Promise<any>) {
    setBusy(key); setError('')
    try { return await fn() }
    catch (e: any) { setError(`${e.code || ''} ${e.message}`.trim()) }
    finally { setBusy('') }
  }

  async function showDiff(version: ConfigVersion) {
    await act(`diff-${version.backup_id}`, async () => {
      const payload = await api<DiffPayload>(`/backups/${version.backup_id}/diff`)
      setDiff(payload)
    })
  }

  async function checkIntegrity(version: ConfigVersion) {
    await act(`integrity-${version.backup_id}`, async () => {
      const res = await api<IntegrityResult>(`/backups/${version.backup_id}/integrity`)
      setIntegrity(prev => ({ ...prev, [version.backup_id]: res }))
    })
  }

  async function requestRestore(version: ConfigVersion) {
    if (justification.trim().length < 10) { setError('Justification de 10 caractères minimum requise.'); return }
    await act(`restore-${version.backup_id}`, async () => {
      const res = await post(`/backups/${version.backup_id}/restore`, { backup_id: version.backup_id, justification })
      setRestoreInfo({ backup_id: version.backup_id, approval_id: res.approval_id, message: `Demande créée (${res.approval_id}) : approuvez-la dans Paramètres → Approbations.` })
      setApprovalId(res.approval_id)
      setVerifyBackupId(version.backup_id)
      setJustification('')
    })
  }

  async function verifyRestore() {
    if (!verifyBackupId || !approvalId) { setError('Renseignez la sauvegarde et l’identifiant d’approbation.'); return }
    await act('verify-restore', async () => {
      setVerifyResult(await post(`/backups/${verifyBackupId}/verify-restore`, { approval_id: approvalId }))
    })
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold"><Archive className="h-4 w-4 text-sky-400" /> Centre de configuration</h2>
          <select className="input max-w-[260px]" value={hostId} onChange={e => setHostId(e.target.value)}>
            {hosts.map(h => <option key={h.id} value={h.id}>{h.ip}{h.hostname ? ` · ${h.hostname}` : ''}</option>)}
          </select>
        </div>
        {history && (
          <p className="text-xs text-slate-400">
            {history.ip} · {history.versions_ok} version(s) valide(s) sur {history.collections} collecte(s) · sauvegardes chiffrées Fernet avec preuve SHA-256.
          </p>
        )}

        {!history || history.versions.length === 0 ? (
          <Empty text="Aucune sauvegarde pour cet équipement. Utilisez Équipements ou Paramètres pour en collecter une." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-2">Version</th><th>Date</th><th>Statut</th><th>Taille</th><th>SHA-256</th><th>Diff</th><th>Intégrité</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {history.versions.map(v => (
                  <tr key={v.backup_id} className="border-b border-slate-800/60 align-top">
                    <td className="py-2 font-semibold text-sky-300">{v.version ?? '—'}</td>
                    <td className="text-slate-400">{fmtDate(v.created_at)}</td>
                    <td><StatusBadge value={v.status} /></td>
                    <td className="text-slate-400">{v.byte_size} o</td>
                    <td className="font-mono text-[10px] text-slate-500">{v.sha256 ? `${v.sha256.slice(0, 14)}…` : '—'}</td>
                    <td className="text-slate-400">{v.diff ? `+${v.diff.added_lines} / −${v.diff.removed_lines} · ${v.diff.anomalies} anomalie(s)` : '—'}</td>
                    <td>
                      {integrity[v.backup_id] ? (
                        <span className="space-y-0.5">
                          <StatusBadge value={integrity[v.backup_id].integrity === 'ok' ? 'ok' : integrity[v.backup_id].integrity === 'not_applicable' ? 'unverified' : 'failed'} />
                          <span className="block text-[9px] text-slate-500">{integrity[v.backup_id].integrity}</span>
                        </span>
                      ) : <span className="text-slate-600">non vérifiée</span>}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        <button className="btn-ghost text-[10px]" onClick={() => showDiff(v)} disabled={!!busy}>Diff</button>
                        <button className="btn-ghost text-[10px]" onClick={() => checkIntegrity(v)} disabled={!!busy || v.status !== 'ok'}>Intégrité</button>
                        <button className="btn-ghost text-[10px]" onClick={() => requestRestore(v)} disabled={!!busy || v.status !== 'ok'}>Restaurer</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex flex-wrap items-end gap-2 border-t border-slate-800 pt-3">
          <div className="min-w-[260px] flex-1">
            <label className="mb-1 block text-[10px] text-slate-400">Justification (pour une demande de restauration)</label>
            <input className="input" value={justification} onChange={e => setJustification(e.target.value)} placeholder="Fenêtre de maintenance validée, retour arrière nécessaire…" />
          </div>
          <span className="pb-2 text-[10px] text-slate-500">Choisissez « Restaurer » sur une version après avoir saisi la justification.</span>
        </div>
        {restoreInfo && (
          <div className="rounded border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-[11px] text-amber-200">
            {restoreInfo.message}
            {restoreInfo.approval_id && <span className="ml-1 font-mono">({restoreInfo.approval_id.slice(0, 8)}…)</span>}
          </div>
        )}
      </div>

      {diff && (
        <div className="card space-y-2">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Différentiel de la sauvegarde <span className="font-mono text-[10px] text-slate-500">{diff.backup_id.slice(0, 8)}…</span></h2>
            <button className="btn-ghost text-[10px]" onClick={() => setDiff(null)}>Fermer</button>
          </div>
          {diff.explanations.length > 0 && (
            <div className="space-y-1">
              {diff.explanations.map((ex, i) => (
                <div key={i} className="rounded border border-slate-800 px-2 py-1.5 text-[11px]">
                  <span className="text-amber-300">{ex.type}</span>
                  <span className="ml-2 text-slate-300">{ex.explication}</span>
                  <div className="text-[10px] text-slate-500">Risque : {ex.risque} · Recommandation : {ex.recommandation}</div>
                </div>
              ))}
            </div>
          )}
          <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 text-[10px] text-slate-300">{diff.diffs.map(d => d.unified_diff).join('\n') || 'Aucun différentiel enregistré pour cette sauvegarde.'}</pre>
        </div>
      )}

      <div className="card space-y-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Undo2 className="h-4 w-4 text-emerald-400" /> Vérification après restauration</h2>
        <p className="text-xs text-slate-400">
          Contrôle le fichier de restauration préparé (hash) et, si SSH est configuré, re-collecte la configuration réelle pour la comparer à la sauvegarde.
        </p>
        <div className="flex flex-wrap gap-2">
          <input className="input max-w-[300px]" placeholder="ID de la sauvegarde" value={verifyBackupId} onChange={e => setVerifyBackupId(e.target.value)} />
          <input className="input max-w-[300px]" placeholder="ID de l'approbation" value={approvalId} onChange={e => setApprovalId(e.target.value)} />
          <button className="btn" onClick={verifyRestore} disabled={busy === 'verify-restore'}>Vérifier</button>
        </div>
        {verifyResult && (
          <div className="space-y-1 rounded border border-slate-800 p-2 text-[11px]">
            <div className="flex items-center gap-2 text-slate-300">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              Fichier préparé : {verifyResult.staged_file?.staged ? <StatusBadge value={verifyResult.staged_file.matches_backup ? 'ok' : 'failed'} /> : 'absent'}
              {verifyResult.staged_file?.note && <span className="text-slate-500">{verifyResult.staged_file.note}</span>}
            </div>
            <div className="text-slate-400">
              Re-collecte : <StatusBadge value={verifyResult.fresh_collection?.status === 'ok' ? 'ok' : verifyResult.fresh_collection?.status || 'unverified'} />
              {verifyResult.fresh_collection?.matches_restored !== undefined && <span className="ml-1">{verifyResult.fresh_collection.matches_restored ? 'identique à la sauvegarde' : 'différente de la sauvegarde'}</span>}
              {verifyResult.fresh_collection?.reason && <span className="ml-1 text-slate-500">{verifyResult.fresh_collection.reason}</span>}
            </div>
            <div className="text-[10px] text-slate-500">{verifyResult.note}</div>
          </div>
        )}
      </div>
    </div>
  )
}
