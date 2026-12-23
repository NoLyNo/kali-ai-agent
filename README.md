# KALI AI NETWORK SECURITY AGENT

Plateforme d'audit, de supervision, de sauvegarde et de sécurisation d'infrastructures réseau **autorisées**, construite en Python/FastAPI + React/TypeScript.

> Ce projet n'exécute jamais d'action réseau hors du périmètre explicitement autorisé, ne présente jamais une fonctionnalité fictive comme opérationnelle et n'affiche jamais une vulnérabilité comme « confirmée » sans preuve d'outil vérifiable.

## Principes de sécurité

- **Mode passif par défaut** : `OPERATION_MODE=observation`, `PASSIVE_ONLY=true`.
- **Périmètre strict** : toute cible hors `AUTHORIZED_NETWORKS` (variables d'environnement) ou des plages validées en base est refusée (`403 POLICY_DENIED`).
- **Exécuteur contrôlé** : liste blanche d'outils, validation déclarative des arguments, `shell=False`, timeouts, limites CPU/mémoire, journalisation de chaque invocation.
- **Pas de secrets dans le code** : JWT, clé de chiffrement des sauvegardes et identifiants passent par `.env`.
- **Approbation humaine** obligatoire pour toute restauration ou remédiation.
- **Statuts de vulnérabilité honnêtes** : `potential`, `unverified`, `confirmed` (preuve obligatoire), `false_positive`. Une bannière de service seule ne prouve jamais une vulnérabilité.

## Architecture

```
kali-ai-agent/
├── backend/                 # FastAPI, SQLAlchemy 2, moteurs et agents
│   ├── agents/              # 9 agents spécialisés + orchestrateur
│   ├── api/                 # application et routeurs REST/WebSocket
│   ├── backups/             # adaptateurs constructeurs, chiffrement, diff, restore
│   ├── core/                # config, logs, erreurs, bus d'événements
│   ├── database/            # modèles, session, repository
│   ├── detection/           # règles d'alerte déterministes
│   ├── knowledge/           # RAG local + abstraction Ollama/OpenAI/Anthropic
│   ├── monitoring/          # sondes de disponibilité/latence réelles
│   ├── network/             # utilitaires IP autorisées, topologie
│   ├── recommendations/     # plans de remédiation (risque, impact, rollback)
│   ├── reporting/           # rapports HTML/PDF depuis les données réelles
│   ├── scanners/            # découverte et scan contrôlés
│   ├── security/            # mots de passe, JWT, RBAC, politique, secrets, audit
│   ├── tools/               # specs d'outils Kali + exécuteur + registre
│   └── vulnerabilities/     # flux CVE (NVD/KEV/EPSS) et corrélation
├── frontend/                # React + TypeScript + Tailwind + Recharts
├── configs/policy.yaml      # politique déclarative (modes, catégories d'outils)
├── docker/                  # images backend/frontend + nginx
├── docs/                    # architecture et documentation
├── scripts/                 # démarrage backend/frontend, tests
├── tests/                   # tests pytest (backend)
├── docker-compose.yml
├── requirements.txt
├── .env.example
└── PROJECT_STATUS.md
```

## Installation

### Pré-requis
- Python 3.11+ (validé sur 3.12.7), Node.js 18+ (validé sur 26.x), npm.
- Optionnel : Kali Linux pour les outils de scan actif, PostgreSQL pour la production, Docker.

### Backend

```powershell
cd kali-ai-agent
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Éditez .env : JWT_SECRET, BACKUP_ENCRYPTION_KEY, BOOTSTRAP_ADMIN_PASSWORD, AUTHORIZED_NETWORKS
```

Génération des secrets :

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"                  # JWT_SECRET
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # BACKUP_ENCRYPTION_KEY
```

Démarrage :

```powershell
.\scripts\run_backend.ps1     # http://127.0.0.1:8000 (docs : /docs)
```

### Frontend

```powershell
cd frontend
npm install
npm run dev                  # http://127.0.0.1:5173 (proxy /api et /ws vers :8000)
```

### Tests

```powershell
.\scripts\test.ps1
```

## Utilisation

1. Renseignez `AUTHORIZED_NETWORKS` avec les plages que vous êtes autorisé à auditer.
2. Créez un compte administrateur initial via `BOOTSTRAP_ADMIN_PASSWORD` au premier démarrage.
3. Connectez-vous au dashboard (8 sections : Vue d'ensemble, Carte réseau, Scanner réseau, Vulnérabilités, Supervision, Assistant IA, Rapports, Paramètres).
4. En mode `observation`, seules les opérations passives sont permises. Passez en `audit` (et `PASSIVE_ONLY=false`) pour les scans actifs, puis `remediation` pour les demandes de restauration.

## Fournisseurs IA

L'assistant fonctionne toujours en mode déterministe local (RAG + règles, sans réseau ni clé).
Fournisseurs supportés : Ollama (local), Google AI Studio (Gemini), Groq, Mistral, OpenRouter, OpenAI et Anthropic
(les quatre premiers proposent une offre gratuite, susceptible d'évoluer côté fournisseur).
Pour activer un LLM, deux options équivalentes :

1. **Interface** : *Assistant IA → Clés API & modèles* (admin) — la clé est chiffrée (Fernet) en base locale et n'est jamais renvoyée par l'API.
2. **Environnement** : `GEMINI_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OLLAMA_BASE_URL`/`OLLAMA_MODEL` dans `.env`.

Les valeurs enregistrées en base priment sur l'environnement ; « Supprimer » revient aux valeurs d'environnement.

## Outils réseau

Le registre détecte réellement chaque binaire (installé, version, permissions, disponible, raison). Sur un hôte sans outils Kali (ex. Windows), ils sont déclarés indisponibles et l'interface le montre honnêtement. Les outils locaux réels (inventaire hôte, table ARP, sonde TCP, latence ICMP) fonctionnent sans binaires externes.

## Déploiement Docker

```bash
cp .env.example .env   # renseigner les secrets
docker compose up -d --build              # backend + dashboard (SQLite)
docker compose --profile postgres up -d   # PostgreSQL optionnel
```

Sur un hôte 8 Go, ne lancez jamais plusieurs services lourds simultanément (PostgreSQL + Redis + Ollama + Greenbone + Zeek + Suricata).

## Documentation

- `docs/ARCHITECTURE.md` : architecture, modèle de données, API, plan de tests, risques.
- `PROJECT_STATUS.md` : état réel de chaque phase et des tests.
