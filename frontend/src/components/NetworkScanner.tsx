import { useCallback, useEffect, useState } from 'react'
import { api, post } from '../api'
import { ErrorBox, fmtDate } from './common'

interface ScanRow {
  id: string
  tool: string
  target: string
  status: string
  command_display: string
  created_at: string
}

export default function NetworkScanner() {
  const [target, setTarget] = useState('127.0.0.1')
  const [ports, setPorts] = useState('22,80,443,445,3389')
  const [serviceDetection, setServiceDetection] = useState(false)
  const [result, setResult] = useState<any>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [history, setHistory] = useState<ScanRow[]>([])

  const load = useCallback(async () => {
    try { setHistory(await api<ScanRow[]>('/scans')) } catch { /* ignore */ }
  }, [])
  useEffect(() => { load() }, [load])

  async function run(path: string, body: object, key: string) {
    setBusy(key); setError(''); setResult(null)
    try {
      const res = await post(path, body)
      setResult(res)
      await load()
    } catch (e: any) { setError(`${e.code}: ${e.message}`) }
    finally { setBusy('') }
  }

  return (
    <div className="space-y-6">
      <ErrorBox error={error} />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card space-y-3">
          <h2 className="text-sm font-semibold">Découverte contrôlée</h2>
          <p className="text-xs text-slate-400">Cible strictement limitée aux plages autorisées. Outils absents signalés comme indisponibles, jamais simulés.</p>
          <input className="input" placeholder="IP, liste d'IP ou CIDR autorisé" value={target} onChange={e => setTarget(e.target.value)} />
          <button className="btn" disabled={!!busy} onClick={() => run('/scans/discover', { target, tool: 'auto' }, 'discover')}>
            {busy === 'discover' ? 'Découverte…' : 'Lancer la découverte'}
          </button>
        </div>
        <div className="card space-y-3">
          <h2 className="text-sm font-semibold">Scan de ports / services</h2>
          <p className="text-xs text-slate-400">En mode audit, utilise Nmap si installé ; sinon sonde TCP locale réelle voter les ports demandés.</p>
          <input className="input" placeholder="Cible autorisée" value={target} onChange={e => setTarget(e.target.value)} />
          <input className="input" placeholder="Ports (ex. 22,80,443 ou 1-100)" value={ports} onChange={e => setPorts(e.target.value)} />
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input type="checkbox" checked={serviceDetection} onChange={e => setServiceDetection(e.target.checked)} />
            Détection de versions (nmap -sV, plus lent)
          </label>
          <button className="btn" disabled={!!busy} onClick={() => run('/scans/scan', { target, ports, tool: 'auto', service_detection: serviceDetection }, 'scan')}>
            {busy === 'scan' ? 'Analyse…' : 'Lancer le scan'}
          </button>
        </div>
      </div>

      {result && (
        <div className="card">
          <h2 className="mb-3 text-sm font-semibold">Résultat réel</h2>
          <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-300">{JSON.stringify(result, null, 2)}</pre>
        </div>
      )}

      <div className="card overflow-x-auto">
        <h2 className="mb-3 text-sm font-semibold">Historique des exécutions enregistrées</h2>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr><th className="py-2">Date</th><th>Outil</th><th>Cible</th><th>Statut</th><th>Commande affichée</th></tr>
          </thead>
          <tbody>
            {history.map(r => (
              <tr key={r.id} className="border-b border-slate-800/60">
                <td className="py-2">{fmtDate(r.created_at)}</td>
                <td className="font-mono text-sky-300">{r.tool}</td>
                <td>{r.target}</td>
                <td>{r.status}</td>
                <td className="max-w-md truncate font-mono text-slate-400">{r.command_display || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
