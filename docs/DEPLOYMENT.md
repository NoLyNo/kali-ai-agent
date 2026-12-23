# DEPLOYMENT

## Prérequis
- Python 3.11+ (validé 3.12/3.14), Node 18+ (validé 24/26), npm.
- Optionnel : Kali Linux (outils réseau), PostgreSQL, Docker, VirtualBox.

## Installation locale (Windows / Linux)
```bash
python -m pip install -r requirements.txt
cp .env.example .env      # renseigner les valeurs ci-dessous
```
Valeurs **obligatoires** dans `.env` :
- `JWT_SECRET` : longue chaîne aléatoire (l'API refuse de démarrer avec un exemple ou < 32 caractères) :
  `python -c "import secrets; print(secrets.token_urlsafe(48))"`
- `BOOTSTRAP_ADMIN_PASSWORD` : 12 caractères minimum (compte admin initial, premier démarrage uniquement)
- `AUTHORIZED_NETWORKS` : vos plages réellement autorisées.
Recommandé : `BACKUP_ENCRYPTION_KEY` (sinon une clé est générée dans `data/.backup.key`).

## Migrations
```bash
python scripts/migrate_db.py        # adopte Alembic si besoin, applique jusqu'à head
```

## Démarrage
```bash
python -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000   # API : http://127.0.0.1:8000/docs
cd frontend && npm install && npm run dev                            # Dashboard : http://127.0.0.1:5173
```
Scripts fournis : `scripts/run_backend.ps1|sh`, `scripts/run_frontend.ps1|sh`, `scripts/test.ps1|sh`.

## Docker
`docker/Dockerfile.backend`, `docker/Dockerfile.frontend`, `docker-compose.yml` (backend + frontend ; profils `postgres` et `redis` optionnels). Non exécuté sur l'hôte de développement (Docker absent) : à valider sur votre machine.

## Kali Linux (VM VirtualBox)
`scripts/install_kali.sh` installe les outils apt, crée le venv, génère les secrets et lance les tests. Carte réseau **pontée** pour joindre le LAN ; NAT + redirection de port pour un accès stable depuis l'hôte.

## PostgreSQL
`DATABASE_URL=postgresql+psycopg://user:password@127.0.0.1:5432/kali_agent` après `pip install "psycopg[binary]"` et `python scripts/migrate_db.py`.

## Profils de ressources (8 Go)
`RESOURCE_PROFILE=light|standard|advanced` + `MIN_FREE_RAM_MB`. Ne jamais lancer Greenbone + Metasploit + Ollama + Suricata + Zeek simultanément.
