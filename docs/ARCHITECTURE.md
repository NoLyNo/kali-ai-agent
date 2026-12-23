# KALI AI NETWORK SECURITY AGENT — Architecture technique définitive

## 1. Constat d'environnement (étape obligatoire 1)

Mesuré le 2026-12-22 sur l'hôte d'exécution :

| Composant | Valeur réelle |
|---|---|
| Système | Windows 11 Professionnel 10.0.26300 x64 (aucun Kali Linux, aucun WSL, aucun Docker) |
| Mémoire | 8 244 354 KB (~7,86 GiB) total, ~692 MiB libres au moment du contrôle |
| Processeur | Intel Core i5-8350U, 4 cœurs / 8 threads |
| Disque | C: 32,5 Go libres ; D: 85,8 Go libres |
| Python / pip | 3.12.7 / 26.1.1 |
| Git / Node / npm | 2.56.1 / v26.13.1 / 11.20.0 |
| Outils Kali | `nmap`, `tshark`, `tcpdump`, `arp-scan`, `netdiscover`, `fping`, `traceroute`, `nikto`, `lynis`, `testssl.sh`, `whatweb`, `zeek`, `suricata`, `snmpget`, `openssl` CLI : **absents** |
| Services lourds | PostgreSQL, Redis, Ollama, Greenbone : **absents** |
| Interfaces réseau | Ethernet 192.168.1.51 ; Ethernet 2 192.168.56.1 (VirtualBox) ; VMware VMnet1/8 ; Wi-Fi 192.168.239.62 ; Loopback 127.0.0.1 |
| Droits | Utilisateur standard Windows, pas de root/raw sockets |

**Choix technique en conséquence :**
- SQLite (WAL) par défaut en développement ; PostgreSQL activable par `DATABASE_URL` sans changer une ligne de code métier.
- Redis désactivé par défaut (bus d'événements en mémoire + WebSockets) ; un adaptateur Redis optionnel existe mais n'est jamais requis.
- Tous les adaptateurs Kali détectent réellement la présence, la version et les permissions au démarrage et exposent `available: false` avec la raison exacte si l'outil est absent. Aucun résultat réseau n'est jamais simulé ni inventé.
- Le moteur d'exécution contrôlée utilise une liste blanche d'outils + un validateur d'arguments + timeout + limitation mémoire/processus (`resource.setrlimit` sur Linux, `CREATE_NO_WINDOW`/Job limits sur Windows) + journalisation. Aucune commande libre générée par un LLM n'est exécutable.
- Développement et tests réels sur cet hôte ; déploiement Kali/Linux documenté dans `docs/DEPLOYMENT_KALI.md`.

## 2. Principes directeurs

1. **Passif par défaut** : `DEFAULT_OPERATION_MODE=observation`, `PASSIVE_ONLY=true`. Les scans actifs exigent une plage IP explicitement autorisée (`AUTHORIZED_NETWORKS`) et un mode `audit` ou `remediation`.
2. **Aucune preuve inventée** : une bannière de service produit une vulnérabilité `potential`, jamais `confirmed`. Une confirmation exige une preuve active vérifiée (sortie d'outil autorisé, preuve de configuration ou CVE confirmé par le moteur de corrélation avec preuve associée).
3. **Aucune commande arbitraire IA** : les agents ne peuvent appeler que des `ToolSpec` enregistrés, avec schéma d'arguments validé (Pydantic) et appartenant à une catégorie autorisée par le mode courant.
4. **Approbation humaine** : toute restauration de configuration ou remédiation passe par une `ApprovalRequest` signée par un utilisateur `admin` avec justification, et journalisée.
5. **8 Go de RAM** : chargement à la demande des agents, un seul worker d'analyse à la fois, pas de PostgreSQL+Redis+Ollama+Greenbone+Zeek+Suricata simultanés.

## 3. Arborescence définitive

```
kali-ai-agent/
├── backend/
│   ├── api/            # FastAPI app, routers, schémas Pydantic, WebSockets
│   ├── core/           # config, logging, events, errors, lifecycle
│   ├── database/       # SQLAlchemy engine, models, repository, migrations
│   ├── security/       # auth JWT, RBAC, secrets (Fernet), audit log, input validation
│   ├── network/        # IP/CIDR authorization, topology, host representation
│   ├── tools/          # exécuteur contrôlé + un module par outil Kali
│   ├── scanners/       # discovery, port/service scan, banner parsing
│   ├── vulnerabilities/# CVE feeds (NVD, CISA KEV, EPSS, MITRE), corrélation, statuts
│   ├── backups/        # adaptateurs constructeurs, chiffrement, diff, restauration approuvée
│   ├── monitoring/     # disponibilité, latence, interfaces, découverte de changements
│   ├── detection/      # règles, corrélation d'événements, scores et alertes
│   ├── agents/         # 9 agents spécialisés + interface agent
│   ├── orchestrator/   # files de tâches, planification, contrôle, bus inter-agents
│   ├── knowledge/      # RAG, index vectoriel local (cosinus), ingestion documentaire
│   ├── recommendations/# génération de plans de remédiation + retour arrière
│   ├── reporting/      # rapports HTML et PDF, historique
│   └── main.py         # point d'entrée uvicorn
├── frontend/
│   └── src/
│       ├── components/ # layout, cartes, badges, tableaux, modals
│       ├── pages/      # Overview, Network Map, Scanner, Vulnerabilities,
│       │               # Live Monitoring, AI Assistant, Reports, Settings
│       ├── dashboard/  # graphiques Recharts + widgets temps réel
│       └── services/   # client API + WebSocket
├── configs/            # config.yaml.example, policies, rules.yaml
├── scripts/            # start_dev.sh/.ps1, check_env.py, seed_demo.py (données réelles uniquement)
├── tests/              # pytest unitaires + intégration API + sécurité
├── docker/             # Dockerfile.backend, Dockerfile.frontend (profil Kali)
├── docs/               # ARCHITECTURE.md, DEPLOYMENT_KALI.md, API.md, STATUS...
├── logs/  reports/  backups/
├── requirements.txt
├── docker-compose.yml
├── .env.example
├── PROJECT_STATUS.md
└── README.md
```

## 4. Communications entre agents

```
                        ┌─────────────────────────────┐
                        │      Orchestrator (CQRS)    │
                        │  TaskQueue + EventBus + DAG │
                        └──────────────┬──────────────┘
                                       │ AgentMessage (task_id, trace_id, payload, policy)
     ┌──────────────┬──────────────────┼──────────────────┬─────────────────┐
     ▼              ▼                  ▼                  ▼                 ▼
 Discovery      Scanner        Vulnerability        Config Audit       Monitoring
  Agent          Agent            Agent               Agent             Agent
     │              │                  │                  │                 │
     └──────────────┴────────┬─────────┴──────────────────┴─────────────────┘
                             ▼
                     Threat Detection Agent
                             │
                 ┌───────────┴────────────┐
                 ▼                        ▼
         AI Security Advisor       Reporting Agent
                 │                        ▲
                 ▼                        │
            Knowledge Agent (RAG) ────────┘
```

- **Format de messages** : `AgentMessage {task_id, trace_id, source, target, action, payload, actor}` (dataclass typée), réponse `AgentResult {agent, status (ok|denied|error), data, error}`. Chaque exécution est persistée dans `AgentRun` (trace_id, durée, entrée/sortie) et auditée.
- **Flux type « audit complet »** :
  1. `DiscoveryAgent` → `Host` et `TopologyEdge` (depuis plage autorisée) → `host.discovered`
  2. `ScannerAgent` → `Service` et `ScanResult` → `host.scanned`
  3. `VulnerabilityAgent` corrèle `Service` avec `CVE` → `Finding` (statut `potential` par défaut)
  4. `ConfigAuditAgent` → `ConfigBackup`, `ConfigDiff`, `ConfigFinding`
  5. `ThreatDetectionAgent` évalue `Finding` + événements → `Alert` (severity)
  6. `AISecurityAdvisor` utilise `KnowledgeAgent` (RAG) → `Recommendation` avec sources citées
  7. `ReportingAgent` → `Report` HTML/PDF
- **Flux « supervision »** : `MonitoringAgent` → `MonitorSample` + `host.down`/`host.new` → `ThreatDetectionAgent` → `Alert` → WebSocket `/ws/events`.
- **Politique** : chaque message est filtré par `PolicyGuard` (mode, réseaux autorisés, outils autorisés, budget de temps). Un refus produit un `AgentResult(status="denied")` audité.

## 5. Interfaces API (FastAPI)

| Groupe | Méthodes / chemins | Description |
|---|---|---|
| Auth | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me` | JWT + argon2, sessions révocables, RBAC |
| Users | `GET/POST /api/v1/users`, `PATCH /api/v1/users/{id}` | Admin uniquement |
| Status | `GET /api/v1/health`, `GET /api/v1/system/tools`, `GET /api/v1/system/mode` | État réel des outils et mode |
| Networks | `GET/POST/DELETE /api/v1/networks` | Plages autorisées (CIDR strict) |
| Hosts | `GET /api/v1/hosts`, `GET /api/v1/hosts/{id}`, `GET /api/v1/topology` | Inventaire et cartographie |
| Tasks | `POST /api/v1/tasks`, `GET /api/v1/tasks`, `GET /api/v1/tasks/{id}`, `GET /api/v1/agents` | Lancement traçable via orchestrateur (Task + AgentRun) |
| Scanner | `POST /api/v1/scans/discover`, `POST /api/v1/scans/scan`, `GET /api/v1/scans` | Découverte / scan contrôlés |
| Vulnerabilities | `GET /api/v1/vulnerabilities`, `PATCH /api/v1/vulnerabilities/{id}/status`, `POST /api/v1/vulnerabilities/correlate`, `GET /api/v1/cves`, `POST /api/v1/cves/import`, `POST /api/v1/cves/sync` | Corrélation, import offline, sync NVD/KEV/EPSS |
| Backups | `GET/POST /api/v1/backups`, `GET /api/v1/backups/{id}/diff`, `POST /api/v1/backups/{id}/restore`, `GET /api/v1/backups/hosts/{host_id}/versions`, `GET /api/v1/backups/{id}/integrity`, `POST /api/v1/backups/{id}/verify-restore` | Sauvegarde, versions, preuve d'intégrité, restauration approuvée et vérifiée |
| SOC | `GET /api/v1/soc/overview`, `GET/POST /api/v1/soc/incidents`, `PATCH /api/v1/soc/incidents/{id}`, `POST /api/v1/soc/logs/ingest`, `GET /api/v1/soc/events`, `POST /api/v1/soc/yara/scan`, `GET /api/v1/soc/yara/status`, `GET /api/v1/soc/playbooks`, `GET /api/v1/soc/incidents/{id}/playbook` | Incidents, ingestion de journaux, YARA, playbooks |
| MITRE | `GET /api/v1/mitre/techniques` | Catalogue ATT&CK local (métadonnées descriptives) |
| Campagnes | `GET/POST /api/v1/campaigns`, `POST /api/v1/campaigns/{id}/{submit,decision,start,stop,report}`, `GET /api/v1/campaigns/status` | Campagnes Red Team approuvées et arrêtables |
| Outils / Ressources | `GET /api/v1/tools/catalog`, `PATCH /api/v1/tools/{name}/enabled`, `GET /api/v1/resources/status` | Tool Manager + Resource Manager 8 Go |
| Approvals | `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide` | Décision humaine obligatoire |
| Monitoring | `POST /api/v1/monitoring/poll`, `GET /api/v1/monitoring/samples`, `GET /api/v1/monitoring/snapshot`, `GET /api/v1/monitoring/alerts`, `PATCH /api/v1/monitoring/alerts/{id}`, `POST /api/v1/monitoring/detect`, `GET /api/v1/events/history` | Supervision et alertes |
| Autonomie | `POST /api/v1/autonomy/start`, `POST /api/v1/autonomy/stop`, `GET /api/v1/autonomy/status` | Boucle autonome bornée avec arrêt réel vérifié entre chaque étape |
| Assessments | `GET /api/v1/platform/security-audit`, `POST /api/v1/redteam/run`, `GET /api/v1/redteam/attack-paths`, `POST /api/v1/blueteam/{baseline,capture,lynis}`, `GET /api/v1/blueteam/interfaces`, `POST /api/v1/purple/evaluate` | Phases 1-4 : sécurité plateforme, Red/Blue/Purple Team |
| AI | `POST /api/v1/ai/chat`, `GET /api/v1/ai/providers`, `GET /api/v1/ai/settings`, `PUT/DELETE /api/v1/ai/settings/{provider}`, `GET/POST /api/v1/knowledge/documents`, `GET /api/v1/knowledge/search` | RAG + abstraction multi-fournisseurs (Gemini, Groq, Mistral, OpenRouter, Ollama, OpenAI, Anthropic) |
| Dashboard | `GET /api/v1/dashboard/overview` | Agrégats réels pour la vue d'ensemble |
| Recommendations | `GET /api/v1/recommendations`, `POST /api/v1/recommendations/{id}/approve` | Plans avec risque/impact/rollback |
| Reports | `GET/POST /api/v1/reports`, `GET /api/v1/reports/{id}/download` | HTML & PDF |
| Audit log | `GET /api/v1/audit-logs` | Traçabilité immuable |
| WebSocket | `/ws/events?token=...` | Événements temps réel (alertes, tâches, découverte) |

Format d'erreur uniforme : `{"detail": {"code": "...", "message": "...", "context": {...}}}`.

## 6. Modèle de données (SQLAlchemy 2)

```
User ──< SessionToken
Role (RBAC: viewer, analyst, operator, admin)
AuthorizedNetwork ──< Host ──< Service ──< Finding >── CVE
                       │          │           │
                       │          │           └── Recommendation
                       ├──< TopologyEdge
                       ├──< MonitorSample
                       ├──< ConfigBackup (chiffré, hash SHA-256)
                       │        └──< ConfigDiff (avant/après + anomalies)
                       └──< ApprovalRequest
Task ──< TaskEvent        Alert ──< AlertEvent
KnowledgeDocument ──< KnowledgeChunk (embedding float[])
Report                AuditLog                ToolInvocation
CVE (cve_id, cvss, epss, kev, description, affected_versions, source, published)
```

Champs obligatoires de traçabilité : `created_at`, `updated_at`, `source`, `evidence` (JSON), `verification_status` pour tout `Finding`.

## 7. Plan de tests

| Niveau | Cible | Outils |
|---|---|---|
| Unitaires | validateur CIDR, liste blanche, parseurs Nmap/XML, diff de config, corrélation CVE, moteur de règles, RAG cosinus, générateurs de rapport | `pytest` |
| Sécurité | refus de plage non autorisée, refus de commande arbitraire, injection d'arguments, RBAC, expiration JWT, chiffrement des sauvegardes, approbation obligatoire | `pytest` + `TestClient` |
| Intégration API | cycle auth → réseau autorisé → découverte réelle sur boucle locale → tâche → événements → rapport | `pytest` + `fastapi.testclient` |
| Frontend | `npm run build` (TypeScript strict + Vite) | `tsc`, `vite build` |
| Environnement | `scripts/check_env.py` : inventaire réel des outils et permissions | `python` |

Aucun test ne dépend d'un outil Kali absent : les adaptateurs sont testés avec des exécutables factices placés dans un `PATH` temporaire contrôlé par le test (binaire de test, jamais de faux résultat en production).

## 8. Risques techniques et mitigations

| Risque | Impact | Mitigation |
|---|---|---|
| Hôte Windows sans Kali/WSL/Docker | Outils réseau absents | Détection honnête, développement complet des couches testables, guide de déploiement Kali + VirtualBox |
| RAM 8 Go, ~700 Mo libres | OOM si services lourds | SQLite, pas de Redis, chargement à la demande, 1 worker, modèles IA optionnels et externes |
| Scan actif hors périmètre | Incident légal | `AuthorizedNetwork` + `PolicyGuard` vérifiés avant **chaque** exécution, mode passif par défaut |
| Injection de commande via LLM | RCE | Aucun shell ; `subprocess.run([...], shell=False)` + schéma Pydantic strict + regex par argument |
| Fauxpositifs CVE | Décisions erronées | Séparation `potential` / `confirmed` / `unverified` / `false_positive`, champ `evidence` obligatoire |
| Secrets dans sauvegardes | Fuite de credentials | Fernet (clé depuis env ou fichier 0600), permissions 0700, jamais de mot de passe dans les logs/API |
| Restauration accidentelle | Coupure réseau | `ApprovalRequest` admin + hash du backup + diff préalable + procédure de rollback obligatoire |
| Dépendances CVE externes indisponibles | Corrélation appauvrie | Import offline NVD/KEV/EPSS JSON + cache SQLite, statut `unverified` explicite |
