# PHASE 0 — Audit du dépôt et plan de développement

> Audit de `kali-ai-agent` en vue de l'évolution vers **KALI AI NETWORK SECURITY AGENT X**.
> Aucune modification de code n'a été faite pour produire ce rapport. Données mesurées le 2026-12-22.

---

## 1. Arborescence réelle

```
kali-ai-agent/
├── backend/            (18 modules, 229 fichiers .py)
│   ├── agents/         orchestrateur + 9 agents spécialisés + registre lazy
│   ├── api/            app FastAPI + 16 routeurs REST/WebSocket
│   ├── assessments/    Phase 1-4 : plateforme, Red/Blue/Purple Team
│   ├── autonomy/       boucle autonome contrôlée avec arrêt réel
│   ├── backups/        adaptateurs constructeurs, chiffrement, diff, service
│   ├── core/           config, logs, erreurs, bus d'événements
│   ├── database/       modèles SQLAlchemy 2, session, repository
│   ├── detection/      moteur de règles déterministes (8 règles)
│   ├── knowledge/      RAG lexical local + abstraction 8 fournisseurs IA
│   ├── monitoring/     sondes de disponibilité/latence réelles
│   ├── network/        périmètre IP, topologie
│   ├── recommendations/ plans de remédiation structurés
│   ├── reporting/      rapports HTML/PDF professionnels
│   ├── scanners/       découverte et scan contrôlés
│   ├── security/       mots de passe, JWT, RBAC, politique, secrets, rate limit, audit
│   ├── tools/          27 specs d'outils + exécuteur contrôlé + registre
│   └── vulnerabilities/ flux NVD/KEV/EPSS et corrélation avec apprentissage
├── frontend/           React + TypeScript + Tailwind + Recharts (18 fichiers source)
├── configs/policy.yaml politique de mode et catégories d'outils
├── docker/             Dockerfile backend/frontend + nginx.conf
├── docs/               ARCHITECTURE.md, PHASE0_AUDIT.md
├── scripts/            run backend/frontend, tests, installateur Kali, génération de rapport
├── tests/              3 fichiers de tests + conftest + helpers
├── data/ logs/ reports/ backups/   (runtime, ignorés par git)
├── docker-compose.yml  requirements.txt  pytest.ini  README.md  PROJECT_STATUS.md  .env.example  .gitignore
└── (pas de dépôt git initialisé, pas d'AGENTS.md, pas de LICENSE)
```

## 2. Analyse du backend

- **Framework** : FastAPI, SQLAlchemy 2 (déclaratif typé), Pydantic v2, Uvicorn simple worker.
- **16 routeurs** : admin/auth, system, networks, dashboard, hosts, tasks/agents, autonomy, assessments, scans, vulnerabilities, backups/approvals, monitoring/WebSocket, equipment, AI/knowledge, reports.
- **Points forts** : séparation nette par domaine, erreurs homogènes (`AppError`), bus d'événements en processus, journal d'audit systématique, exécuteur d'outils isolé.
- **Faiblesses** : état de la boucle autonome et du rate limiter en mémoire (perdu au redémarrage, non partagé entre workers) ; pas de migrations (create_all) ; pas de couche de planification.

## 3. Analyse du frontend

- 13 composants React/TS, 11 sections : Vue d'ensemble (SOC), Carte réseau, Scanner, Équipements, Vulnérabilités, Supervision, Agents & tâches, Red/Blue/Purple, Assistant IA, Rapports, Paramètres.
- Client API simple avec jeton Bearer, WebSocket temps réel, Recharts, Tailwind.
- **Manques** : pas de tests frontend, pas de routeur (navigation par état), pas d'error boundary, pas de gestion centralisée des 401, pas de thème clair.

## 4. Analyse des agents

- Orchestrateur `Orchestrator.dispatch` avec liste blanche agent→actions, `Task` + `AgentRun` persistés, traces et audit.
- 9 agents : Découverte, Scanner, Vulnérabilités, Audit de configuration, Supervision, Détection, Conseiller IA, Rapports, Connaissances. Chargement lazy pour la RAM.
- **Manquants** vs la cible (14) : Network Architect, Firewall Security, Active Directory Security, Incident Response, Compliance.

## 5. Analyse de la base de données

- **26 tables** : utilisateurs/sessions, réseaux autorisés, hôtes/services/topologie, scans, CVE/findings, backups/diffs, mesures, alertes, tâches/runs/événements, approbations, recommandations, connaissances (documents/chunks), rapports, audit, invocations d'outils, clés fournisseurs, chemins d'attaque, baselines.
- SQLite WAL par défaut, PostgreSQL supporté via `DATABASE_URL` (non testé sur serveur PostgreSQL réel).
- **Manques** vs cible : SecurityCampaigns, CampaignApprovals, EvidenceFiles, SecurityIncidents, PurpleScenarios, MITREMappings, DetectionResults, ConfigVersions, ToolRegistry élargi.

## 6. Analyse de la sécurité

**Implémenté et testé** : Argon2 pour les mots de passe, JWT + sessions révocables en base, RBAC 4 rôles, rate limiting des connexions (5/5 min → 429), refus de démarrage avec secret d'exemple, audit append-only, chiffrement Fernet des sauvegardes et clés IA, exécuteur à liste blanche (`shell=False`, validation d'arguments, timeouts, limites CPU/RAM), périmètre autorisé vérifié côté serveur, HTTP 403 hors périmètre, audit interne de la plateforme (12 contrôles).

**Absent / à renforcer** : MFA (TOTP/WebAuthn), politique de mot de passe du compte bootstrap (longueur non imposée), rotation des secrets, TLS/révocation (terminaison externe), en-têtes de sécurité HTTP, purge automatique des sessions expirées au-delà du démarrage, tests de sécurité dédiés, scan de dépendances automatisé, jeton WebSocket en query string (visible dans les logs, à remplacer par un sous-protocole).

## 7. Analyse du système de sauvegarde

- Adaptateurs Cisco IOS/ASA, Juniper, MikroTik, Fortinet, HP ProCurve, Linux/OpenSSH + générique.
- Collecte via SSH à clé uniquement (`BACKUP_SSH_KEY`), ou fichier local (`backups/seeds/`), ou SNMP système.
- Chiffrement Fernet, SHA-256, diff unifié, détection d'anomalies expliquées, audit de durcissement (patterns + paramètres absents), findings avec preuve.
- Restauration uniquement via demande d'approbation + fichier vérifié (hash) préparé pour application manuelle.
- **Limites** : collecte SSH/SNMP réelle non validée (pas d'équipements accessibles ici) ; pas d'historique de versions dédié côté UI ; Greenbone non exercé.

## 8. Analyse des outils Kali

- **27 outils** en liste blanche : nmap (+ host discovery, NSE), netdiscover, arp-scan, fping, traceroute, tshark, tcpdump, mtr, iperf3, scapy, greenbone, nikto, lynis, testssl.sh, whatweb, zeek, suricata, snmp, psutil, outils locaux réels (inventaire, ARP, sonde TCP, latence ICMP), SSH config read, lecture de config locale.
- Détection réelle (installé/version/permissions/disponible/raison) affichée dans l'UI.
- Sur Windows : la plupart sont `unavailable` (déclarés, jamais simulés) ; dans la VM Kali : nmap, arp-scan, netdiscover, fping, tshark, tcpdump, nikto, whatweb, snmpget présents.
- **Manques** : métadonnées enrichies de la fiche outil demandée (team, risk_level, capabilities, supported_modes), outils Burp/ZAP/ffuf/nuclei/searchsploit/amass/theHarvester/john/hashcat/bloodhound/netexec/impacket/aircrack/kismet/volatility/yara, gestion des dépendances d'outils.

## 9. Analyse des intégrations IA

- 8 fournisseurs : local déterministe, Ollama, OpenAI, Anthropic, Gemini, Groq, Mistral, OpenRouter (compatibles OpenAI mutuels).
- Clés chiffrées en base via l'UI, jamais renvoyées, audit des modifications ; fallback déterministe garanti ; RAG lexical local avec citations.
- **Manques** : embeddings sémantiques réels (option sentence-transformers/FAISS), base vectorielle, ingestion de documents PDF/Docx, RAG sur historique d'incidents, évaluation formelle des réponses, garde-fous de prompt (le LLM ne peut certes exécuter aucune commande arbitraire grâce à l'exécuteur).

## 10. Analyse Red Team

- Existant : découverte, scan, exposition web optionnelle (whatweb/nikto), chemins d'attaque persistés comme hypothèses avec technique MITRE, refus hors périmètre.
- **Manques** : notion de campagne (R1-R4), approbations par campagne, recon étendue, tests web approfondis (ZAP/ffuf/nuclei), validation d'exploitation en labo, audit de mots de passe, AD, sans-fil, gestion des preuves.

## 11. Analyse Blue Team

- Existant : baseline d'inventaire avec alertes nouvel hôte/port, capture tshark bornée (filtres en liste blanche) analysée (ARP spoofing, clair, scan SYN), 8 règles de détection, alertes acquittables, supervision réelle, drifts expliqués, Lynis.
- **Manques** : ingestion de logs (journalctl/auditd/syslog), YARA, Suricata/Zeek en service, cycle de vie des incidents (modèle dédié, chronologie), procédures de réponse, page SOC dédiée, métriques MTTD/MTTR.

## 12. Analyse Purple Team

- Existant : évaluation hypothèse → détection attendue → détecté/manqué/non testé, à partir des alertes réelles.
- **Manques** : scénarios réutilisables, rejeu, comparaison avant/après, couverture de détection par technique, taux de faux positifs, page « Detection Coverage », mapping MITRE persistant.

## 13. Résultats des tests

- `python -m pytest tests/ -q` : **38 passed** (Windows hôte et VM Kali Linux).
- `npx tsc --noEmit` : 0 erreur ; `npm run build` : succès.
- Parcours navigateur réel validé (connexion, navigation, tâches agents, autonomie avec arrêt, onboarding équipement, rapports, Red/Blue/Purple).
- **Pas de tests frontend automatisés**, pas de couverture mesurée, pas de tests de charge.

## 14. Bugs et vulnérabilités

Corrigés pendant le développement (avec tests de régression) : parseur ping dépendant de la langue, `cves/sync` 422, téléchargement de rapport 401, `RLIMIT_NPROC` cassant nmap, attribut `portid` nmap, auto-détection shell, faux positif Lynis, sessions expirées.

Restants / risques connus :
- Jeton WebSocket en query string (journalisable).
- Rate limiter et état d'autonomie en mémoire (single worker uniquement).
- `create_all` ne migre pas les colonnes existantes → besoin d'Alembic avant évolution du schéma.
- Politique de longueur du mot de passe bootstrap non appliquée.
- Dépendances non scannées automatiquement (pas de `pip-audit`).
- Intégrations Kali actives non validées sur cet hôte.
- Pas de tests frontend.

## 15. Fonctionnalités opérationnelles (prouvées par tests)

Auth JWT + sessions, RBAC, audit ; exécuteur contrôlé ; détection honnête des outils ; découverte/scan ; persistance hôtes/services/topologie ; CVE import/corrélation avec statuts honnêtes ; sauvegardes chiffrées + diff + audit de configuration ; 9 agents + orchestrateur ; supervision + détection + alertes ; RAG + assistant IA + 8 fournisseurs ; recommandations ; rapports HTML/PDF ; dashboard SOC 11 sections ; autonomie bornée avec arrêt ; Phase 1-4 assessments ; rate limiting ; refus de démarrage avec secret d'exemple.

## 16. Fonctionnalités incomplètes

- Intégrations Kali actives (nmap, tshark, greenbone, nikto, lynis…) : codées, non exécutées faute de binaires sur l'hôte Windows (dans la VM Kali : partiellement disponibles).
- Collecte SSH/SNMP réelle des configurations constructeurs.
- Capture tshark en direct (droits root requis).
- PostgreSQL (code supporté, non testé en réel), Docker (fichiers fournis, non exécutés).
- RAG lexical seulement.

## 17. Fonctionnalités manquantes (vs vision X)

MFA ; campagnes Red Team + approbations ; validation d'exploitation en labo ; audit de mots de passe ; AD ; sans-fil ; tests web avancés ; YARA/Volatility ; Suricata/Zeek en service ; incidents structurés ; planificateur d'automatisation ; centre de conformité ; gestionnaire de ressources ; 14 sections du dashboard ; 5 agents ; 14 documents requis ; migrations Alembic ; tests frontend.

## 18. Compatibilité 8 Go de RAM

- Profil actuel LIGHT : FastAPI (1 worker) + React/Vite + SQLite + outils légers ≈ quelques centaines de Mo.
- Profils proposés : **LIGHT** (défaut, audité), **STANDARD** (PostgreSQL optionnel + Suricata *ou* Zeek), **ADVANCED** (Greenbone, Metasploit, Ollama — jamais tous ensemble).
- Mesures en place : agents lazy, `max_concurrent_tools=1`, limite mémoire outil 512 Mo, bus d'événements local, Redis optionnel, plafonds RAM docker-compose.
- Attention VM : Kali (3 Go) + Ubuntu (3 Go) simultanément sur 8 Go est déjà limite ; une seule VM de test à la fois.

## 19. Architecture cible

Conserver les modules existants (aucun renommage destructeur) et ajouter progressivement :
- `backend/red_team/` → reprend `assessments/redteam.py` + campagnes/approbations/preuves.
- `backend/blue_team/` → reprend `assessments/blueteam.py` + logging/YARA/IR.
- `backend/purple_team/` → reprend `assessments/purple.py` + scénarios/rejeu/couverture.
- `backend/kali_tools/` → enrichit `tools/` (fiches outil, dépendances, modes).
- Frontend : éclater `components/` en `pages/`, `features/red-team`, `blue-team`, `purple-team`, `charts/`, `services/`, `hooks/` à mesure que les pages arrivent.
- Migration DB : introduire Alembic (baseline = schéma actuel) avant toute nouvelle table.

## 20. Plan de développement priorisé

| Ordre | Phase | Contenu | État actuel |
|---|---|---|---|
| 0 | Audit | ce rapport | ✅ |
| 1 | Fondations sécurité | Alembic, MFA TOTP, politique de mot de passe, en-têtes, tests sécurité, WS token en sous-protocole | Partiel |
| 2 | Tool Manager / exécuteur | fiches outil complètes, Resource Manager, profils RAM | Partiel |
| 3 | Red Team | campagnes R1-R2, approbations, recon/web étendus, preuves | Partiel |
| 4 | Blue Team | incidents, logs, YARA, Suricata/Zeek, page SOC | Partiel |
| 5 | Config management | historique de versions, restauration vérifiée | Bon |
| 6 | Vuln mgmt + IR | gestion vulnérabilités + incidents/chronologie | Partiel |
| 7 | Exploitation Validation | labo isolé + Metasploit, approbations strictes | Non commencé |
| 8 | Purple Team | scénarios, rejeu, couverture, métriques | Partiel |
| 9 | Orchestrateur multi-agents + RAG | 5 agents supplémentaires, embeddings | Partiel |
| 10 | Automatisation | planificateur, dry-run, rollback | Partiel (boucle) |
| 11 | Dashboard 25 sections | 14 sections restantes | 11/25 |
| 12 | Tests, optimisation, docs | tests frontend/perf/sécurité, 14 documents | Partiel |

### Fichiers à modifier (priorité 1)
`backend/database/models.py`, `backend/api/app.py`, `backend/security/*`, `backend/agents/registry.py`, `backend/tools/registry.py`, `frontend/src/App.tsx`, `frontend/src/types.ts`, `requirements.txt`, `PROJECT_STATUS.md`.

### Nouveaux fichiers nécessaires (priorité 1)
`alembic.ini` + `migrations/`, `backend/security/mfa.py`, `backend/api/routers/mfa.py`, `backend/resources/manager.py`, `backend/planning/scheduler.py`, `docs/*` (14 documents), tests dédiés sécurité/frontend.

### Dépendances à ajouter (proposées, non installées)
`alembic`, `pyotp` (MFA), `pytest-cov`, `pip-audit`, `psycopg[binary]` (PostgreSQL), `yara-python` (Blue Team), `paramiko` (collecte config en bibliothèque) ; frontend : `vitest`, `@testing-library/react`, `react-router-dom` ; optionnel : `sentence-transformers`, `redis`.

### Migrations
Introduire Alembic avec une révision baseline du schéma actuel (26 tables) avant toute évolution ; préserver `data/kali_agent.db` de la VM (sauvegarde avant migration).

### Risques de régression
Renommages de modules, changement du flux d'authentification (MFA), évolution du schéma sans migration, ajout d'agents modifiant la liste blanche, dépendances lourdes sur 8 Go.

### Critères de validation par phase
- Suite `pytest` complète verte sur Windows **et** Kali, sans régression.
- `tsc` + build frontend verts.
- Parcours navigateur réel sans erreur console pour toute nouvelle page.
- Aucune fonctionnalité déclarée opérationnelle sans test réel ou déclaration explicite d'indisponibilité.
- Audit interne de la plateforme sans constat critique.
