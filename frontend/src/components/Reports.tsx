import { useCallback, useEffect, useState } from 'react'
import { api, post } from '../api'
import { Empty, ErrorBox, fmtDate } from './common'

interface ReportRow {
  id: string
  title: string
  report_type: string
  format: string
  summary: Record<string, number>
  generated_by: string | null
  created_at: string
}

export default function Reports() {
  const [reports, setReports] = useState<ReportRow[]>([])
  const [title, setTitle] = useState('Rapport d’audit de sécurité')
  const [format, setFormat] = useState<'html' | 'pdf'>('html')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    try { setReports(await api<ReportRow[]>('/reports')); setError('') }
    catch (e: any) { setError(e.message) }
  }, [])
  useEffect(() => { load() }, [load])

  async function generate() {
    setError(''); setNotice('')
    try {
      const res = await post('/reports', { title, report_type: 'audit', format })
      setNotice(`Rapport ${res.id} généré à partir des données réelles.`)
      await load()
    } catch (e: any) { setError(`${e.code}: ${e.message}`) }
  }

  async function download(report: ReportRow) {
    setError(''); setNotice('')
    try {
      // A plain link cannot carry the Bearer token: fetch with auth, then save as blob.
      const resp = await fetch(`/api/v1/reports/${report.id}/download`, {
        headers: { Authorization: `Bearer ${localStorage.getItem('kali_token') || ''}` },
      })
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `kali_audit_${report.id}.${report.format}`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      setNotice(`Rapport ${report.id} téléchargé.`)
    } catch (e: any) { setError(`Téléchargement impossible : ${e.message}`) }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      {notice && <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-4 py-3 text-xs text-emerald-200">{notice}</div>}
      <div className="card flex flex-wrap items-end gap-3">
        <div className="min-w-[240px] flex-1">
          <label className="mb-1 block text-xs text-slate-400">Titre du rapport</label>
          <input className="input" value={title} onChange={e => setTitle(e.target.value)} />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-400">Format</label>
          <select className="input" value={format} onChange={e => setFormat(e.target.value as 'html' | 'pdf')}>
            <option value="html">HTML</option>
            <option value="pdf">PDF</option>
          </select>
        </div>
        <button className="btn" onClick={generate}>Générer</button>
      </div>

      <div className="card overflow-x-auto">
        <h2 className="mb-3 text-sm font-semibold">Rapports générés ({reports.length})</h2>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr><th className="py-2">Date</th><th>Titre</th><th>Format</th><th>Équipements</th><th>Findings</th><th>Alertes</th><th>Auteur</th><th>Téléchargement</th></tr>
          </thead>
          <tbody>
            {reports.map(r => (
              <tr key={r.id} className="border-b border-slate-800/60">
                <td className="py-2">{fmtDate(r.created_at)}</td>
                <td>{r.title}</td>
                <td className="uppercase text-sky-300">{r.format}</td>
                <td>{r.summary?.hosts ?? '—'}</td>
                <td>{r.summary?.findings ?? '—'}</td>
                <td>{r.summary?.alerts ?? '—'}</td>
                <td>{r.generated_by || '—'}</td>
                <td><button className="text-sky-400 hover:underline" onClick={() => download(r)}>Télécharger</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {reports.length === 0 && <Empty text="Aucun rapport généré." />}
      </div>
    </div>
  )
}
