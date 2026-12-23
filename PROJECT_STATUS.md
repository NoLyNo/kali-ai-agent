# PROJECT_STATUS — KALI AI NETWORK SECURITY AGENT

Dernière mise à jour : 2026-12-22

## Environnement vérifié
- Hôte : Windows 11 Pro 10.0.26300 x64, 8,24 Go RAM, i5-8350U, Git 2.56.1, Python 3.12.7, Node 26.13.1, npm 11.20.0.
- Absents : Kali Linux, WSL, Docker, nmap, tshark, tcpdump, snmpget, redis, psql, openssl CLI.
- Conséquence : les intégrations Kali sont réellement codées avec détection/validation, et déclarées `unavailable` sur cet hôte ; aucune donnée réseau n'est inventée. Les mesures locales réelles (inventaire hôte, table ARP, sonde TCP, latence ICMP) fonctionnent sans binaires Kali.

## Phases
| Phase | Statut | Preuve |
|---|---|---|
| 1 — Architecture | Terminé | `docs/ARCHITECTURE.md`, `docs/PHASE0_AUDIT.md` |
| 2 — Environnement | Terminé | Audit machine + dépendances backend installées et versions vérifiées |
| 3 — Backend (FastAPI, DB, auth, RBAC, audit) | Terminé et testé | `tests/test_phase3_4.py` |
| 4 — Intégration outils Kali (25 specs, exécuteur contrôlé) | Terminé et testé | `backend/tools/`, `tests/test_phase3_4.py` |
| 5 — Network Discovery | Terminé et testé | `backend/scanners/discovery.py`, `tests/test_phases_5_to_12.py` |
| 6 — Audit et vulnérabilités (NVD/KEV/EPSS/import offline, corrélation) | Terminé et testé | `backend/vulnerabilities/` |
| 7 — Sauvegarde de configuration (adaptateurs, chiffrement, diff, restore approuvé) | Terminé et testé | `backend/backups/` |
| 8 — Multi-agents (9 agents + orchestrateur) | Terminé et testé | `backend/agents/` |
| 9 — Monitoring et détection | Terminé et testé | `backend/monitoring/`, `backend/detection/` |
| 10 — Dashboard React/TypeScript | Terminé et validé | `frontend/src/` — `npx tsc --noEmit` 0 erreur, `npm run build` OK (dist généré). Vue d'ensemble reconstruite façon SOC : santé des incidents (jauge + formule), enquête IA ancrée, attribution des menaces, topologie réelle, KPI, radar de menaces, incidents acquittables, tendance 7 jours, flux temps réel |
| 11 — IA et recommandations (RAG lexical, providers) | Terminé et testé | `backend/knowledge/`, `backend/recommendations/` |
| 12 — Reporting HTML/PDF | Terminé et testé | `backend/reporting/` — rapport professionnel : page de garde, indice de risque justifié, synthèse exécutive, périmètre/méthodologie, inventaire, findings détaillés avec base de preuve, configurations/anomalies, alertes, plan de remédiation, annexes (outils réels, traçabilité, limites), pagination « Page X / Y » |
| 13 — Tests et déploiement | Terminé (réserve : Docker non exécutable sur cet hôte) | 23 tests backend ; démarrage uvicorn réel vérifié ; parcours navigateur réel validé (connexion, 9 sections, exécution d'une tâche agent, sonde de supervision) ; scripts, Dockerfile et docker-compose fournis |

## Fonctionnalités opérationnelles (vérifiées par tests)
- Auth JWT + sessions révocables, RBAC 4 rôles, journal d'audit.
- Exécuteur d'outils contrôlé : whitelist, validation stricte d'arguments, `shell=False`, timeouts, journalisation `ToolInvocation`.
- Détection honnête des outils Kali : installé/version/disponible/raison (nmap absent => `available: false`).
- Découverte et scan réseau réels limités au périmètre autorisé (refus HTTP 403 hors périmètre).
- Sonde TCP réelle avec bannière, persistance des hôtes/services/topologie.
- Import CVE offline, corrélation avec statuts `potential/unverified/confirmed/false_positive` ; une bannière seule ne produit jamais `confirmed`.
- Sauvegardes chiffrées Fernet + SHA-256, diff unifié, détection d'anomalies, audit de configuration faible, restauration uniquement via approbation humaine.
- 9 agents chargés à la demande, orchestrateur traçable (Task + AgentRun).
- Supervision (ping réel, latence, perte), 7 règles de détection, alertes acquittables.
- Assistant IA ancré sur la base réelle et le RAG avec citations ; fournisseurs Ollama/OpenAI/Anthropic abstraits, fallback déterministe.
- Gestion des clés API IA depuis l'interface (admin) : stockage chiffré Fernet en base, jamais renvoyées par l'API, modèles/URL modifiables, suppression = retour aux variables d'environnement, modifications auditées.
- Rapports HTML et PDF générés depuis les données réelles, téléchargement contrôlé anti-traversée.
- Dashboard React (Vue d'ensemble SOC, Carte réseau, Scanner, Équipements, Vulnérabilités, Supervision, Agents & tâches, Assistant IA, Rapports, Paramètres) avec WebSocket temps réel.
- Onboarding d'équipement : enregistrement dans le périmètre autorisé, scan réel, collecte SSH chiffrée, audit des paramètres faibles et recommandations priorisées, avec statut honnête par étape (ok / failed / denied).
- Boucle autonome contrôlée (découverte → scan → corrélation → détection) avec bouton d'arrêt réel (drapeau vérifié entre chaque étape et pendant l'attente), statut live et historique des cycles.
- Apprentissage local déterministe : les décisions analyste (confirmé / faux positif) ajustent la confiance des nouvelles correspondances CVE (aucun entraînement de modèle) ; durcissement manquant détecté dans les configurations (AAA, syslog, NTP, SSHv2, port-security…).
- Phase 1 (sécurité de la plateforme) : refus de démarrer si `JWT_SECRET` d'exemple/faible, limitation des tentatives de connexion (5/5 min → 429), audit interne classé par gravité avec preuves (secrets jamais affichés, RBAC, sessions, dépendances, `shell=True`, CORS, exposition réseau), purge des sessions expirées.
- Phase 2 (Red Team non destructif) : découverte/scan réels, exposition web optionnelle (whatweb/nikto), chemins d'attaque théoriques persistés comme hypothèses avec technique MITRE ATT&CK.
- Phase 3 (Blue Team) : baseline d'inventaire avec alertes sur tout nouvel hôte/port, capture tshark bornée (filtres en liste blanche) analysée (ARP spoofing, protocoles en clair, scan SYN), durcissement Lynis, explication en français des dérives de configuration.
- Phase 4 (Purple Team) : pour chaque hypothèse, technique MITRE, détection attendue et résultat réel (détecté / manqué / non testé).
- Phase 1 du plan X (fondations) : migrations Alembic (baseline + MFA, appliquées à la base de démo avec copie préalable), MFA TOTP (RFC 6238) complet avec étape de connexion et limitation des tentatives, politique de mots de passe (12 caractères + lettre + chiffre ; refus de démarrage si mot de passe bootstrap trop court), en-têtes de sécurité HTTP, jeton WebSocket transmis par sous-protocole (plus dans l'URL), purge des sessions expirées, handler de validation 422 robuste.
- Phase 2 du plan X (outils et ressources) : Kali Tool Manager avec fiches déclaratives (équipe Red/Blue/Core, risque, capacités, modes supportés, format de sortie, dépendances, timeout) fusionnées avec la détection réelle, activation/désactivation administrateur auditée et appliquée par l'exécuteur ; Resource Manager avec profils LIGHT/STANDARD/ADVANCED, métriques réelles (RAM, CPU, disque, RSS, threads, concurrence), seuil de RAM libre et refus honnête (`throttled`) si les ressources manquent.
- Phase 3 du plan X (Red Team) : campagnes R1/R2 avec approbation humaine obligatoire (R3/R4 refusés : laboratoire isolé non implémenté), séparation des devoirs pour les risques élevés, exécution bornée traçable, arrêt coopératif, résultats/preuves persistés et rapport lié.
- Phase 4 du plan X (Blue Team SOC) : incidents structurés avec cycle de vie, assignation et chronologie ; ingestion de journaux syslog/sshd/sudo avec détections E001/E002/E003 créant alertes et incidents ; analyse YARA réelle (5 règles) sur échantillons uploadés ; page SOC.
- Phase 5 du plan X (Configurations) : historique de versions par équipement, preuve d'intégrité (déchiffrement + SHA-256, détection d'altération), vérification après restauration (fichier préparé + re-collecte SSH optionnelle), explications des dérives en français ; page Centre de configuration.
- Phase 6 du plan X (Vulnerability Management + IR) : catalogue MITRE ATT&CK local et enrichissement des techniques, historique des décisions d'un finding depuis le journal d'audit, playbooks de réponse à incident documentés (commandes jamais exécutées par la plateforme).
- Phase 8 du plan X (métriques Purple) : couverture de détection par technique MITRE et globale, écarts de détection, MTTD/MTTR calculés depuis les enregistrements réels, taux de faux positifs (alertes/findings) et précision des alertes, avec définition exacte de chaque métrique.
- Phase 9 du plan X (agents) : 14 agents désormais (ajout de NetworkArchitectAgent, FirewallSecurityAgent, ActiveDirectorySecurityAgent, IncidentResponseAgent, ComplianceAgent), chacun avec des actions réelles et des limites déclarées (export AD fourni par l'opérateur, auto-évaluation technique non certifiante). RAG sémantique non fait : recherche lexicale locale uniquement.
- Phase 10 du plan X (Automatisation) : tâches planifiées persistantes (découverte, scan, corrélation, détection, baseline, audit plateforme), planificateur en processus avec arrêt propre, dry-run sans action réseau, exécution contrôlée avec résultats enregistrés, activation/désactivation auditée. Les actions destructives ne sont pas planifiables (approbation humaine uniquement).
- Phase 11 du plan X (dashboard) : 22 sections (les 25 demandées couvertes par regroupement : Incident Management et Detection Coverage sont dans SOC/Purple, Evidence & Reports dans Rapports) ; nouvelles pages : Sécurité web, Chasse aux menaces, Pare-feu, Active Directory, Conformité, Validation labo (honnêtement non implémentée avec prérequis affichés).
- Orchestration hybride (nouveau plan) : Phase 0 audit/conception (`docs/ORCHESTRATION_PHASE0.md`) approuvée, Phase 1 livrée (contrats Pydantic `backend/contracts/` : AgentCapability/BaseAgentContract avec adaptateur des 14 agents, AgentTask/AgentResult, AgentMessage sans commande exécutable possible, machine à états des missions validée).
- Orchestration hybride Phase 2 : Agent Router construit sur le catalogue déclaratif (sans charger les agents), Task Manager persistant (`missions`, `mission_tasks` avec dépendances/priorités/tentatives bornées, `mission_checkpoints` pour la reprise après redémarrage), messages d'agents structurés persistés (`agent_messages`, payload data-only) et publiés sur le bus, annulation de mission.
- Orchestration hybride Phase 3 : Request Analyzer déterministe (intention, cible extraite, périmètre vérifié, risque, permissions), Mission Planner (templates de plans avec dépendances, critères de réussite et conditions d'arrêt), Engine Selector traçable, Central Orchestrator (analyse → plan → sélection moteur → mission persistée → approbation humaine si risque élevé) et API `/missions` (création, liste, détail, annulation, moteurs).
- AI Intelligence Engine (plan AI) : Phase AI-0 audit/conception livrée, puis AI-1 à AI-10 implémentées et testées : contrats unifiés versionnés (registre, rétro-compatibilité), Intent V2 (alias sans doublon, multi-intentions, ambiguïté) + faits de contexte datés, raisonnement structuré (décomposition, hypothèses, cause probable, vérification), intelligence multi-agents (agrégation, conflits, récupération), routeur de modèles déterministe avec politique de confidentialité, mémoire gouvernée (fraîcheur, purge auditée, corrections), RAG versionné avec reranking mesuré, garde-fous renforcés (anti-jailbreak, redaction d'entrée), synthèse de réponses et interface. 323 tests backend.
- CVE & Vulnerability Intelligence Engine (nouveau plan) : Phase 0 audit/conception (9 documents `docs/CVE_*`) approuvée, puis Phases 1 à 6 livrées : recherche CVE avancée avec fraîcheur des sources, détection enrichie (6 statuts, preuves structurées, backports, scan/résumé), priorisation multi-facteurs justifiée, remédiation sourcée avec approbation humaine et vérification réelle, interface CVE à 6 onglets, connecteurs CVE.org/OSV/bulletins constructeurs. 168 tests backend + 9 frontend.
- Consolidation V2 (architecture, outils, missions, privilèges) : Phase 0 (`docs/KALI_MODULES_PHASE0.md`) approuvée, puis Phases 1 à 8 livrées : santé des outils + historique, compatibilité/intelligence des outils, autorisation hybride A/B/C/D avec approbations liées à l'opération exacte, Mission Planner avec contrats Pydantic et Dry Run réel (`SIMULATED`), Privilege Manager (polkit/PTY locaux, sessions en métadonnées, sudoers recommandé jamais appliqué), scheduler enrichi (priorités, dépendances, pause/reprise, reprise sûre), Execution Intelligence (outils, redondance, ordre, ressources), interfaces (Privilege Center, aperçu de plan, dry-run, santé/compatibilité, contrôles scheduler). Statut de mission `SCHEDULED` ajouté (jamais direct vers RUNNING).
- Network Discovery & Multi-Protocol Device Management (nouveau plan) : Phase 0 audit/conception (`docs/DISCOVERY_EQUIPMENT_PHASE0.md`) approuvée, puis étapes 1 à 9 livrées : jobs de découverte persistants avec permission `discover` et annulation coopérative ; moteur multi-sources fusionné (observations datées par source, déduplication) ; identification avec preuves et historique ; inventaire UI (statuts distincts, filtres, tableau de bord) ; identifiants chiffrés et adaptateurs SSH/SNMPv3/HTTPS-REST/WinRM (capacités déclarées) ; UI de configuration de connexion ; détail 9 onglets (interfaces collectées réellement en local via psutil) ; liens de topologie fondés sur preuve MAC et mémoire infrastructure enrichie.
- AI Assistant Engine (nouveau plan) : Phase 0 livrée (audit + conception dans `docs/AI_ASSISTANT_{ARCHITECTURE,PROVIDERS,MEMORY,RAG,SECURITY,API,ROADMAP}.md`), puis Phases 1 à 9 implémentées et testées : contrats assistant + Core/Conversation Manager, 16 intentions + Context Manager, métriques fournisseurs (façade, latence réelle, sortie bornée), raisonnement structuré + aperçu de mission, création/exécution de mission sur demande explicite via l'orchestrateur central, Tool Calling Manager + garde-fous (injection de prompt balisée, garde de sortie, modes sans escalation), mémoire complète (préférences, propriété des conversations, rétention/purge auditée), RAG hybride BM25 + évaluation mesurée, 8 modes spécialisés. Interface conversationnelle (modes, historique, raisonnement, plan, mission, export Markdown) validée en navigateur.
- Orchestration hybride Phase 10 : tests de sécurité transverses (accès non authentifié sur 8 endpoints, RBAC, JWT altéré, injection SQL inoffensive, traversée de chemin, upload hors limite), index sur colonnes chaudes prouvés par EXPLAIN QUERY PLAN, documentation clôturée. LangGraph installé et validé sur l'hôte (moteur de workflows exécuté réellement) ; optionnel sur les autres hôtes avec repli Python tracé.
- Orchestration hybride Phase 9 : interface « Missions » du dashboard (soumission analysée, liste, détail avec plan/tâches/résultats/checkpoint, approbation/rejet, démarrage, arrêt, annulation, rafraîchissement live).
- Orchestration hybride Phase 4 : Python Engine (exécution réelle dépendance-aware via l'orchestrateur d'agents existant, validateur de résultat, reprise après interruption avec avertissement d'idempotence), LangGraph Engine (expérimental, chaîne topologique, non validé sur cet hôte car langgraph absent - repli explicite), Mission Runner en thread avec arrêt coopératif (mission PAUSED reprenable), API run/stop/runner-status. Tests : ordre des dépendances prouvé par les horodatages, mission non approuvée refusée (409).
- Phase 12 du plan X (tests et documentation) : tests frontend Vitest + Testing Library (9 tests), durcissement du client API (stockage local absent), documentation complète (AGENTS.md, ARCHITECTURE, TECHNICAL_DESIGN, MULTI_AGENT_DESIGN, RED_TEAM, BLUE_TEAM, PURPLE_TEAM, KALI_TOOLS, SECURITY_DESIGN, DATABASE_DESIGN, API_REFERENCE, DEPLOYMENT, TESTING, ROADMAP, PHASE0_AUDIT).

## Fonctionnalités incomplètes
- Intégrations Kali actives (nmap, tshark, greenbone, nikto, lynis…) : code réel mais non exécutables sur cet hôte Windows (binaires absents). À valider sur Kali.
- Collecte SSH/SNMP réelle des configurations constructeurs : nécessite `BACKUP_SSH_KEY` + hôtes accessibles (non disponibles ici).
- Embeddings RAG lexicaux (hachage de mots) : pas d'embeddings neuronaux.
- Docker/deploy : fichiers fournis, non exécutés sur cet hôte (Docker absent).

## Bugs connus
- Corrigé (2026-12-23) : divergence entre `create_all` au démarrage et l'historique Alembic (des tables créées en avance faisaient échouer les migrations). `init_db` n'altère plus une base déjà gérée par Alembic ; bases recalées migration par migration (copies `*.before_repair`).
- Aucun bloquant. Les tests backend passent (23/23).
- Corrigés avec test de régression : parseur ping dépendant de la langue (Windows FR « temps<1ms ») qui marquait à tort un hôte joignable comme injoignable ; `POST /api/v1/cves/sync` renvoyait 422 (contrat body Pydantic) ; favicon 404 ; téléchargement de rapport via lien navigateur renvoyait 401 (remplacé par fetch authentifié + blob).
- Déconnexion automatique sur session expirée : toute réponse 401 sur une requête authentifiée efface le jeton et ramène à l'écran de connexion avec le message « Session expirée ou révoquée » (validé en navigateur) ; le WebSocket se reconnecte avec back-off si la session est encore valide.

## Tests réussis / échoués
- `python -m pytest tests/ -q` : 49 passed (backend complet, SQLite isolé) sous Windows et sous Kali Linux.
- Parcours navigateur réel (Chromium via l'app) : connexion admin, navigation des 9 sections, exécution d'une tâche `AISecurityAdvisor.advise` (statut `ok`, trace_id, 102 ms), sonde de supervision 127.0.0.1 (~0,5 ms, aucune fausse alerte host-down), 0 erreur console hors favicon corrigé.
- `npx tsc --noEmit` (frontend) : 0 erreur.
- `npm run build` (frontend) : succès, `frontend/dist/` généré.
- Démarrage réel uvicorn : `GET /api/v1/health` → 200 ; `GET /api/v1/hosts` sans jeton → 401.
- Aucun test échoué.

## Déploiement Kali Linux (VM VirtualBox « kali », 192.168.239.125)
- Projet transféré par SSH (`kali@192.168.239.125`), venv Python 3.14 installé, outils Kali présents : nmap, arp-scan, netdiscover, fping, tshark, tcpdump, nikto, whatweb, snmpget (lynis absent).
- `scripts/install_kali.sh` : installe les outils apt, crée le venv, génère les secrets dans `.env` et exécute les tests.
- Bug réel trouvé en VM et corrigé : `RLIMIT_NPROC=64` dans l'exécuteur faisait échouer nmap (« Cannot fork ») car la limite compte tous les processus de l'utilisateur ; limite retirée (CPU et mémoire conservées).
- Tests rendus indépendants de la plateforme (nmap présent sous Kali, absent sous Windows ; hôte de test créé explicitement).
- Scan nmap : `-sT` (rapide, sans privilège) par défaut ; `-sV` (détection de versions, lent) désormais strictement optionnel (`service_detection`), car il dépassait le timeout sur des services inconnus.
- Bug réel trouvé en VM et corrigé : le parseur nmap XML lisait l'attribut `port` au lieu de `portid` → services enregistrés sur le port 0 (test de régression ajouté).
- **Validation double plateforme** : `python -m pytest tests/ -q` → 27 passed sous Windows ET 27 passed sous Kali Linux (VM). Serveur réel démarré dans la VM : `GET /api/v1/health` → 200, `GET /health` → 200.

## Amélioration UI/UX professionnelle - page « Vue d'ensemble » (2026-12-23)

### 1. Design tokens (avant → après)
- **Avant** : valeurs Tailwind dispersées dans chaque composant (aucune échelle typographique centralisée), cartes homogènes mais non factorisées.
- **Après** : `frontend/src/styles/tokens.ts` (source unique) - `colors`, `typography` (`pageTitle` 20/600, `section` 13/600 uppercase tracking, `cardTitle`, `value` 24/700 tabular, `label` 11/500 muted, `body`, `meta`), `spacing` (multiples de 4), `radius`, `shadows`, `layout` (`dashboardGrid` 12 colonnes, `card`, `noOverflow` = `min-w-0`, `scrollArea`), `emptyState`. `frontend/tailwind.config.js` étendu (fontSize `page/section/value/label`, `shadow-card`, `spacing-card`).

### 2. Page Vue d'ensemble (et fondations transversales)
| Problème observé | Correction |
|---|---|
| Overflow horizontal (mesuré `overflowX: true` avant) | `min-w-0` sur les enfants flex/grid, container d'actions `flex-wrap` sans `shrink-0`, racine `h-screen overflow-hidden` → **mesuré `overflowX: false` après** |
| Troncatures (sous-titre, "45 événements en mém…") | troncature propre (`truncate`) + tooltip complet (`title`) sur le compteur d'événements |
| Sidebar coupée sans scroll | nav `min-h-0 flex-1 overflow-y-auto` (mesuré : scrollHeight 913 > clientHeight 351, scrollable) + **mode repliable icônes** (aria-label, `aria-current` sur l'item actif, footer compact) |
| Hiérarchie typographique faible | tokens appliqués (titre de page, valeurs tabulaires, labels) |
| Cartes à densité inégale | KPI uniformisés (icône en pastille, valeur `tabular-nums`), topologie à hauteur fixe |
| Jauge peu lisible | bandes de seuils colorées + légende, formule déplacée en tooltip |
| « 0 liens » non exploité | état vide actionnable : « Lancer une découverte AUTO » |
| Incidents surchargés | temps relatif (« il y a 5 min ») + bordure colorée par sévérité |
| Graphique peu lisible | tooltip enrichi (unités, jour), légende, axes épurés |
| Enquête IA passive | actions réelles : « Corréler CVE ↔ services » et « Ouvrir l'assistant » |

### 3. Vérifications
- `npx tsc --noEmit` → **0 erreur** · `npm test` → **9 passed** · `npm run build` → **succès**.
- Rendu : overflow horizontal mesuré et corrigé à la largeur disponible (255 px du navigateur intégré). **1366/1536/1920 px NON vérifiables visuellement depuis cette session** (le viewport du navigateur intégré n'est pas redimensionnable) ; le code repose sur des breakpoints Tailwind (`md:`, `xl:`) et aucune largeur fixe hors sidebar repliable - à confirmer sur un écran large.

### 4. Non touché (et pourquoi)
- Les autres pages : règle « une page à la fois » - elles restent dans l'état validé précédemment.
- Aucun changement backend ni format de données API ; aucune nouvelle dépendance UI.

## Mission « application fonctionnelle et à jour » - 2026-12-23

### 1. Inventaire Phase 0 (état AVANT)
| Domaine | Résultat mesuré |
|---|---|
| Backend démarrage | ✅ `GET /api/v1/health` → `{"status":"ok",...,"mode":"audit"}` (aucune erreur de démarrage) |
| Frontend démarrage | ✅ `npm run dev` → HTTP 200 sur `127.0.0.1:5173` |
| Tests backend | ✅ **327 passed** (couverture 87 %) |
| Tests frontend | ✅ **9 passed** (2 fichiers) |
| Build frontend | ✅ `npm run build` OK (avertissement : chunk > 500 kB, non bloquant) |
| `npm audit --omit=dev` | ✅ 0 vulnérabilité en production |
| Dépendances frontend | 13 paquets en retard, **uniquement des majeures** |
| Dépendances Python | cryptography 51.0.1, httpx 0.29.0, pydantic 2.14.4, pydantic_core 2.50.5, pytest-cov 7.1.0, reportlab 5.2.0 |

**CE QUI MARCHE** : démarrage backend/frontend, 327 tests backend, 9 tests frontend, build, migrations, health-check.
**CE QUI NE MARCHE PAS** : rien de fonctionnel constaté dans cet environnement (aucun échec de test, aucune erreur de démarrage).
**CE QUI N'A JAMAIS ÉTÉ TESTÉ (limites de l'environnement)** : outils Kali réels sous Windows (nmap, tshark, hping…), WinRM/WMI (`pywinrm` absent), SNMP réel (`snmpget` absent), Docker, polkit/pkexec, PostgreSQL.

### 2. Corrections (problème → cause → fichiers → preuve)
| Problème | Cause | Fichiers | Preuve |
|---|---|---|---|
| Aucun (aucune régression fonctionnelle) | — | — | suite verte |
| Artefact de build suivi par git | `tsconfig.tsbuildinfo` commité | `.gitignore`, `frontend/tsconfig.tsbuildinfo` (désuivi) | commit `25866c3` |

### 3. Dépendances mises à jour
| Dépendance | Avant | Après | Tests après |
|---|---|---|---|
| pydantic (+ pydantic_core) | 2.12.5 (core 2.41.5) | **2.14.4** (core 2.50.5) | ✅ 327 passed |
| httpx | 0.28.1 | **0.29.0** | ✅ 327 passed |
| pytest-cov (dev) | 6.3.0 | **7.1.0** (`requirements-dev.txt` : `<8.0`) | ✅ 10 tests ciblés + coverage OK |

**Bloquées - validation requise (rupture majeure) :**
- `cryptography` 46.0.7 → **51.0.1** : cumule PYSEC-2026-3552/3553/3554 et GHSA-537c-gmf6-5ccf (corrigées à partir de 48.0.1). `requirements.txt` épingle `<47` ; le saut majeur (Fernet, hachages, Argon2) doit être validé par l'administrateur.
- `reportlab` 4.5.1 → 5.2.0 (majeure, génération PDF).
- Frontend : React 19, Vite 8, Vitest 5, TypeScript 7, Tailwind 4, jsdom 31, lucide 1.x… toutes majeures - elles nécessitent une réécriture (> 30 lignes) : validation requise. Les 5 vulnérabilités npm dev-only ne se corrigent que par ces majeures (vitest/jsdom).
- `pillow` 13.0.0 (CVE-2026-137940) : aucune version corrigée publiée.

### 4. État final (commandes exécutées)
| Commande | Résultat |
|---|---|
| `python -m pytest tests/ -q` | ✅ 327 passed (65-70 s), couverture 87 % |
| `npm test` | ✅ 9 passed |
| `npm run build` | ✅ succès |
| `python -c "from backend.api.app import app; ..."` | ✅ **218 routes OpenAPI**, 34 routeurs chargés |
| `python scripts/migrate_db.py --database sqlite:///<base fraîche>` | ✅ schéma complet créé à head |
| `npm audit --omit=dev` | ✅ 0 vulnérabilité production |
| `pip-audit -r requirements.txt` | ⚠️ 8 CVE dans 2 paquets (cryptography, pillow) - documentées |

### 5. Reste non fonctionnel ou non testable
- Outils Kali sous Windows : indisponibles, déclarés par la plateforme (jamais simulés).
- WinRM/WMI : `pywinrm` absent. SNMP : `snmpget` absent. Docker : absent. Polkit : absent sous Windows (à valider sur Kali).
- PostgreSQL : non exécuté.
- Exécution réelle de la CI GitHub Actions : impossible avant un push sur GitHub.

### 6. Points de restauration
- Tags/commits git : `pre-dependency-updates` (tag), `cef7f85` (initial), `86dc06c`, `0d05920` (outillage d'audit), `25866c3` (tsbuildinfo).
- Copies de base de données : `data/kali_agent.db.before_migration` et `.before_repair` (runtime, ignorés par git).

## Plan d'action d'audit (outillage, CI, documentation) - 2026-12-23

Aucun code applicatif modifié, excepté les erreurs F-level exigées par l'étape 4.

| Étape | Statut | Preuve | Écarts / notes |
|---|---|---|---|
| 1. Versionnement | ✅ fait | `git init` + commit `cef7f85` (489 fichiers, 50 637 insertions) puis `86dc06c` (.gitattributes) ; `git status --short` = 0 ligne ; `git log --oneline` = 2 commits | Secrets : aucun secret réel détecté (seuls des motifs factices de test dans `tests/test_assistant_guardrails.py:49,53,155,162`) ; `.env` absent du dépôt. `.gitignore` complété (dist/, caches ruff/mypy, couverture, `*.log`). Identité locale générique `kali-ai-agent <agent@local.invalid>` à remplacer. Aucun dépôt distant configuré → à faire manuellement : `git remote add origin <url>` puis `git push -u origin master`. |
| 2. CI GitHub Actions | ✅ fait (non exécutable avant push) | `.github/workflows/ci.yml` validé par `yaml.safe_load` : jobs `backend` et `frontend`, déclencheurs `push`/`pull_request` sur `main`, actions épinglées (`checkout@v4`, `setup-python@v5`, `setup-node@v4`) | La CI installe aussi `requirements-dev.txt` (car `pytest.ini` active `--cov`). Nécessite un push sur GitHub pour s'exécuter réellement. |
| 3. Couverture | ✅ fait | `pytest` + `pytest-cov` : **87 %** global (12 492 statements, 1 609 manqués) ; 327 passed ; config `.coveragerc` + `pytest.ini` | 9 modules < 50 % : `guardrails/safety_policy.py` 0 %, `discovery/interfaces.py` 0 %, `tools/monitoring/snmp.py` 23 %, `vulnerabilities/feeds.py` 27 %, `tools/audit/greenbone.py` 37 %, `tools/parsers.py` 38 %, `tools/monitoring/zeek.py` 39 %, `tools/monitoring/suricata.py` 46 %, `equipment/adapters/winrm.py` 46 %. |
| 4. Lint & typage | ✅ fait (F) / dette listée | `ruff check --select F backend/ tests/` → **All checks passed** ; mypy : **73 erreurs** (mode non strict) | Dette ruff restante : 198 (UP017 x114, I001 x36, UP037 x14, UP042 x10, E402 x7, UP035 x5, UP047 x3, UP041 x3, E741 x2, UP034 x2, UP031 x1, UP012 x1). Corrections F : 43 auto-fixes + vrai bug `timedelta` non importé (`automation/scheduler.py`) + 9 imports `Any` + 3 variables inutilisées. Suite rejouée après corrections : **327 passed**. |
| 5. Audit dépendances | ✅ fait (aucune correction appliquée) | `pip-audit -r requirements.txt` : **8 vulnérabilités connues dans 2 paquets** ; `npm audit --omit=dev` : **0 vulnérabilité** en production | À valider avant mise à jour : `cryptography` 46.0.7 → 48.0.1/49.0.0/50.0.0 (PYSEC-2026-3552/3553/3554, GHSA-537c-gmf6-5ccf) - saut majeur, risque de rupture élevé (`requirements.txt` épingle `<47`) ; `pillow` 13.0.0 (CVE-2026-137940) sans version corrigée publiée. Environnement d'outillage complet : ~40 lignes CVE (requests, urllib3, werkzeug, uv). |
| 6. Licence & changelog | ✅ fait | `LICENSE` (MIT) + `CHANGELOG.md` (Keep a Changelog, [Unreleased] + 0.1.0) | Aucun code tiers vendored (bibliothèques via pip/npm) : MIT applicable. Titulaire du copyright à ajuster si nécessaire. |

### Actions restantes (nécessitent la VM Kali)
- 8 : validation réelle polkit/PTY et outils Kali (améliorera la couverture de `snmp.py`, `parsers.py`, `feeds.py`).
- 9 : factorisation des helpers de test et découpage des gros composants (effort L).

## Prochaines tâches (sur hôte Kali Linux autorisé)
1. Valider les adaptateurs Kali actifs (nmap, tshark, nikto, lynis, greenbone) avec les binaires installés.
2. Valider la collecte SSH/SNMP réelle des configurations constructeurs avec des équipements accessibles.
3. Valider `docker compose up` sur un hôte disposant de Docker.
