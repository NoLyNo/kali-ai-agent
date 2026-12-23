# KALI TOOL MANAGER · MISSION PLANNER · SCHEDULER · PRIVILEGE MANAGER - PHASE 0

> Audit réel du dépôt `kali-ai-agent` et conception (2026-12-23).
> **Aucune modification de code, aucune installation, aucun outil exécuté.** À valider avant la Phase 1.

## 1. Audit du projet existant (vérifié)

| Domaine | Composant réel | Emplacement |
|---|---|---|
| Outils | Tool Manager : fiches (team, risque, capacités, modes, format, dépendances), détection réelle, interrupteur admin | `backend/tools/manager.py`, table `tool_states` |
| Exécution | Exécuteur contrôlé : liste blanche, ArgRule, périmètre, permissions, état admin, porte de ressources, `shell=False`, limites, audit | `backend/tools/executor.py`, table `tool_invocations` |
| Registre | 27 outils, specs déclaratives, parseurs réels | `backend/tools/registry.py` |
| Orchestration | Contrats Pydantic, analyseur (7 intentions), planificateur, sélecteur, moteurs Python/LangGraph, runner, API missions | `backend/orchestration/`, `backend/contracts/` |
| Persistance missions | `missions`, `mission_tasks`, `mission_checkpoints`, `agent_messages` | 10 statuts (`PENDING…PAUSED`) |
| Approbations | `ApprovalRequest` partagé (restauration, campagnes, missions, remédiation, patch) | `approval_requests` |
| Planificateur | `scheduled_jobs` + thread, 6 types d'action, dry-run, activation auditée | `backend/automation/` |
| Autorisations | RBAC viewer/analyst/operator/admin, permissions dont `discover` | `backend/security/rbac.py` |
| Authentification | JWT + sessions révocables, MFA TOTP, rate limiting, en-têtes, MFA | `backend/security/`, `admin.py` |
| Secrets | Store chiffré Fernet (identifiants équipements, clés IA, MFA) | `credential_store`, `provider_settings`, `users.mfa_secret_encrypted` |
| Ressources | Profiles LIGHT/STANDARD/ADVANCED, sémaphore, seuil RAM, métriques psutil | `backend/resources/manager.py` |
| Frontend | Équipements, Missions, Automatisation, Outils & ressources, SOC, Security Intelligence, Assistant | `frontend/src/components/` |
| Tests | 219 backend (Windows), 217 + 2 skipped (Kali), 9 frontend | `tests/` |

Constats : la base est solide et réutilisable, mais les quatre modules demandés ne sont que partiellement couverts.

## 2. Architecture actuelle

```mermaid
flowchart TB
  UI[React Dashboard] --> API[FastAPI /api/v1]
  API --> ASSIST[AI Assistant]
  ASSIST --> ORCH[Central Orchestrator]
  ORCH --> SEL[Engine Selector]
  SEL --> PY[Python Engine]
  SEL --> LG[LangGraph Engine]
  PY --> AG[14 Agents]
  LG --> AG
  AG --> EXEC[Secure Execution Engine]
  EXEC --> TOOLS[27 ToolSpecs]
  EXEC --> RES[Resource Manager]
  ORCH --> DB[(SQLite/PostgreSQL: missions, tasks, approvals, audit)]
  SCHED[Automation Scheduler] --> JOBS[scheduled_jobs]
  JOBS --> ORCH
```

## 3. Architecture cible

```mermaid
flowchart TB
  UI[React: Tools Center · Mission Planner · Scheduler · Privilege Center] --> API[FastAPI]
  API --> PRIV[Privilege Manager<br/>polkit / PTY · sessions temporaires · aucun secret stocké]
  API --> PLAN[AI Mission Planner<br/>plan Pydantic · estimation · dry-run]
  PLAN --> AUTHZ[Hybrid Authorization Engine<br/>A/B/C/D déterministe]
  AUTHZ --> PRIV
  PLAN --> ORCH[Central Orchestrator existant]
  ORCH --> HYB[hybrid_engine existant]
  HYB --> AG[Agents]
  AG --> EXEC[Secure Execution Engine existant]
  EXEC --> TM[Kali Tool Manager<br/>registry · compatibilité · santé]
  EXEC --> RES[Resource Manager]
  SCHED[Execution Scheduler] --> ORCH
  SCHED --> DB[(missions · scheduled_jobs · privilege_sessions · tool_health_checks)]
  INTEL[Execution Intelligence] --> PLAN
  INTEL --> TM
```

Aucun second orchestrateur : le planner produit un plan, l'orchestrateur existant exécute, l'exécuteur reste la seule passerelle.

## 4. Réutilisation des composants

| Besoin | Existant | Décision |
|---|---|---|
| Registre d'outils | `ToolSpec` + `ToolRegistry` | **Étendre** (catégories, fiche enrichie, compatibilité) |
| Détection d'outils | `detect_version`, `check_permissions` | **Réutiliser** |
| État admin d'un outil | `ToolState` | **Réutiliser** |
| Exécution | `ControlledExecutor` | **Réutiliser sans modification de contrat** |
| Ressources | `ResourceManager` | **Réutiliser** |
| Missions | contrats + Task Manager + moteurs | **Étendre** (statut SCHEDULED, estimation, plan API) |
| Approbations | `ApprovalRequest` | **Réutiliser** |
| Planification | `scheduled_jobs` + scheduler | **Étendre** (priorité, dépendances, récurrence, pause) |
| Secrets | store Fernet | **Réutiliser** (jamais de mot de passe sudo) |
| Audit | `AuditLog` | **Réutiliser** |

## 5. Fonctionnalités manquantes

- Module A : historique de santé des outils, catalogue de catégories (10), moteur de compatibilité (version/dépendances/sortie parsable), propositions d'installation (jamais automatiques), profils mémoire/CPU par outil.
- Module B : modèles de plan Pydantic dédiés, estimation durée/RAM, aperçu de plan, dry-run, endpoints approve/reject, re-planification dynamique bornée.
- Module C : priorités, dépendances, pause/reprise, récurrence planifiée, récupération après redémarrage avec revalidation des opérations sensibles, file et verrous, anti-doublons, notifications d'échec.
- Module D : **tout le gestionnaire de privilèges** (polkit, PTY, sessions temporaires, moteur d'autorisation hybride).
- Execution Intelligence : sélection comparée d'outils, estimation des ressources, détection de conflits.
- Statut de mission `SCHEDULED` absent de l'enum (le prompt l'exige).

## 6. Architecture détaillée des modules

### A. Kali Tool Manager
- `registry/` : définitions structurées (`ToolDefinition`) issues des `ToolSpec` réels + métadonnées.
- `discovery/` : détection existante, catégories (mapping des 10 catégories demandées).
- `compatibility/` : vérifie existence, exécutable, version, dépendances, permissions, mode d'opération, sortie parsable → statut `INSTALLED/AVAILABLE/UNAVAILABLE/VERSION_UNKNOWN/DEPENDENCY_MISSING/INCOMPATIBLE/DISABLED` avec raison.
- `health/` : `tool_health_checks` (historique), contrôle à la demande sans opération intrusive.
- Propositions d'installation : package, source officielle, dépendances, disque estimé, risques, commande pour revue admin (jamais exécutée).

### B. AI Mission Planner
- `intent/` : réutilise l'analyseur (16 intentions assistant + 7 d'orchestration) étendu aux 13 types de mission.
- `planning/` : templates de plan → étapes typées (`MissionPlanStep`) avec agent, outil, arguments validés (par le validateur de l'outil, en dry-run), prérequis, permissions, risque, timeout, sortie attendue, critères de succès, gestion d'échec.
- `validation/` : plan valide si tous les agents/outils existent, arguments valides, scope autorisé, ressources estimées sous seuil.
- `risk_analysis/` : risque global = max des risques d'étape + exposition + KEV éventuel.
- `resource_estimation/` : consommation estimée à partir du profil de l'outil et du nombre de cibles (bornes documentées).
- Séparation stricte : Assistant (propose) → Planner (construit/valide) → Orchestrator (coordonne) → Executor (exécute).

### C. Execution Scheduler
- Extension de `scheduled_jobs` : `priority`, `depends_on`, `mode` (`now|later|scheduled|recurring|event`), `cron_expression`/`interval`, `mission_id`, `paused`, `max_runs`, `retry_policy`, `last_error`, `approval_required_each_run`.
- File avec verrous (un job à la fois), priorités LOW/NORMAL/HIGH/CRITICAL, pause/reprise/annulation, anti-doublons (empreinte action+cible).
- Récupération après redémarrage : les jobs planifiés reprennent ; une opération sensible interrompue passe en `PAUSED` et exige une revalidation (jamais de reprise silencieuse).
- Deux missions identiques ne tournent jamais en parallèle (verrou par mission).
- Ressources : max 2 tâches légères, 1 lourde (profils existants).

### D. Secure Sudo Authentication Manager
- `PrivilegeManager` : décide si une opération exige des privilèges (table `requires_sudo` de la fiche outil), si sudo est disponible, si une session valide existe, si une approbation est nécessaire.
- **Méthode graphique (polkit)** : la demande est déléguée à un composant local de confiance (`pkexec` / agent polkit). L'interface web ne voit jamais le mot de passe et ne peut pas afficher une fausse boîte de dialogue.
- **Méthode terminale (PTY)** : uniquement en local, via un vrai terminal interactif qui laisse `sudo` s'authentifier. Aucune capture, aucun envoi à un LLM, aucun stockage (ni SQLite, ni env, ni argv, ni fichier temporaire).
- Sessions de privilège : métadonnées seulement (id, utilisateur, méthode, expiration, empreinte d'opération, révoquée) - **jamais de secret**.
- Sudoers : la plateforme **recommande** des règles à moindre privilège (ex. `kali ALL=(root) NOPASSWD: /usr/bin/nmap`), jamais modifiées automatiquement.
- Interdit : shell root arbitraire, sudo généré par LLM, opérateurs shell, chaînage, escalade hors opération approuvée.

### Execution Intelligence
- Sélection d'outil comparée (score capacité/risque/disponibilité), anti-redondance (scan récent identique), estimation durée/RAM, détection de conflits (deux outils lourds), ordre d'exécution, recommandation d'alternative plus sûre, explication du choix.

## 7. Conception de l'authentification sudo sécurisée

```mermaid
sequenceDiagram
  participant U as Administrateur
  participant W as Dashboard
  participant P as Privilege Manager
  participant S as Système local (polkit ou PTY)
  participant E as Secure Execution Engine
  W->>P: demande d'opération sensible (avec justification)
  P->>P: évaluer permission, catégorie A/B/C/D, approbation requise
  P-->>U: affiche l'opération exacte, risques, effets attendus
  U->>P: approuve (human approval)
  P->>S: demande d'authentification locale si nécessaire
  S-->>U: dialogue système (mot de passe jamais transmis au web)
  S-->>P: résultat d'authentification (succès/échec/expiration)
  P->>E: exécution avec les contrôles existants
  E-->>P: résultat + preuve
  P-->>W: statut + journal (sans secret)
```

## 8. Flux d'autorisation hybride

| Catégorie | Exemples | Comportement |
|---|---|---|
| **A - Faible risque** | versions d'outils, interfaces, inventaire, historique, lecture de sauvegardes autorisées | exécution si permission, sans sudo inutile |
| **B - Contrôlée** | découverte locale, scans autorisés, audit config, capture, supervision | périmètre + permissions + ressources, approbation selon politique, sudo seulement si nécessaire |
| **C - Sensible** | changement de config, pare-feu, redémarrage de service, validation active | opération exacte présentée, risques expliqués, **approbation humaine explicite**, privilège si nécessaire, exécution via l'exécuteur, vérification, audit |
| **D - Interdite** | cibles non autorisées, attaques destructrices, vol d'identifiants, malwares, persistance, évasion, exfiltration, root illimité, DoS | rejet déterministe - l'IA ne peut pas contourner |

L'authentification ne vaut jamais autorisation : la permission est évaluée indépendamment.

## 9. Workflow d'exécution

```mermaid
flowchart LR
  REQ[Demande] --> PLAN[Planifier]
  PLAN --> PREV[Aperçu + estimation]
  PREV --> DRY[Dry Run optionnel]
  DRY --> AP{Approbation humaine}
  AP -->|refus| END[Rejet]
  AP -->|accord| PRIV{Privilège requis ?}
  PRIV -->|oui| AUTH[Authentification locale polkit/PTY]
  PRIV -->|non| EXEC
  AUTH --> EXEC[Secure Execution Engine]
  EXEC --> VERIF[Vérification résultat]
  VERIF --> EV[Preuves + audit]
  EV --> REPORT[Rapport / inventaire]
```

## 10. Structure de dossiers proposée (adaptée au dépôt réel)

```
backend/
├── kali_tools/            # A
│   ├── registry.py (extension tools/manager.py)
│   ├── compatibility.py
│   ├── health.py
│   └── install_proposals.py
├── orchestration/         # B (extension)
│   ├── mission_plan.py     # contrats Pydantic MissionPlan/Step
│   ├── resource_estimation.py
│   └── replanning.py
├── automation/            # C (extension)
│   ├── queue.py
│   ├── recurrence.py
│   └── recovery.py
├── privileges/            # D
│   ├── manager.py
│   ├── polkit.py          # dialogue système local (jamais depuis le web)
│   ├── terminal.py        # PTY local interactif
│   ├── authorization.py   # moteur hybride A/B/C/D
│   └── audit.py
└── execution_intelligence.py
frontend/src/components/
├── KaliToolsCenter.tsx    # étend ToolsManager
├── MissionPlanner.tsx     # étend Missions
├── SchedulerCenter.tsx    # étend Automation
├── PrivilegeCenter.tsx    # nouveau
└── ExecutionDetails.tsx   # dans Missions
```

## 11. Contrats Pydantic proposés

```python
class ToolDefinition(BaseModel):
    tool_id: str; name: str; executable: str; version: str | None
    category: Literal["network_discovery","network_admin","network_analysis","vulnerability_assessment",
                      "security_monitoring","incident_response","configuration_auditing",
                      "controlled_security_testing","system_admin","forensics"]
    capabilities: list[str]; argument_schema: dict; permission_level: str
    requires_sudo: bool; risk_level: Literal["low","medium","high","critical"]
    timeout: int; memory_limit_mb: int; cpu_limit: int
    supported_targets: list[str]; output_parser: str | None
    enabled: bool; verification_status: str

class MissionPlanStep(BaseModel):
    step_id: str; description: str; agent_id: str; tool_id: str | None
    validated_arguments: dict; prerequisites: list[str]; required_permissions: list[str]
    risk_level: str; timeout_seconds: int; expected_output: str
    success_criteria: list[str]; failure_handling: str

class MissionPlan(BaseModel):
    mission_id: str; objective: str; mission_type: str; scope: str
    target_assets: list[str]; selected_agents: list[str]; selected_tools: list[str]
    execution_steps: list[MissionPlanStep]; dependencies: dict[str, list[str]]
    estimated_duration_seconds: int | None; resource_estimate: dict
    risk_assessment: dict; required_permissions: list[str]
    approval_requirements: list[str]; validation_criteria: list[str]
    rollback_strategy: str; status: str; created_at: datetime

class AuthorizationDecision(BaseModel):
    category: Literal["A","B","C","D"]; allowed: bool; reason: str
    requires_approval: bool; requires_privilege: bool; required_permission: str | None

class PrivilegeRequest(BaseModel):
    operation: str; tool_id: str | None; required_permission: str
    method: Literal["polkit","terminal","none"]; justification: str

class PrivilegeSession(BaseModel):
    session_id: str; username: str; method: str; granted_at: datetime
    expires_at: datetime; revoked: bool; operation_fingerprint: str  # metadata only

class ScheduledJobContract(BaseModel):
    job_id: str; name: str; mode: Literal["now","later","scheduled","recurring","event"]
    priority: Literal["LOW","NORMAL","HIGH","CRITICAL"]; depends_on: list[str]
    interval_minutes: int | None; scope: str | None; mission_id: str | None
    approval_required_each_run: bool; status: str
```

## 12. Endpoints API proposés (adaptés aux conventions existantes)

```
GET  /api/v1/kali-tools                     (existe sous /tools/catalog - alias proposé)
GET  /api/v1/kali-tools/{tool_id}
POST /api/v1/kali-tools/discover
POST /api/v1/kali-tools/{tool_id}/health-check
GET  /api/v1/kali-tools/categories

POST /api/v1/missions/plan                 {objective, target, mode}
GET  /api/v1/missions/{mission_id}/plan
POST /api/v1/missions/{mission_id}/dry-run
POST /api/v1/missions/{mission_id}/approve
POST /api/v1/missions/{mission_id}/reject

GET/POST /api/v1/scheduler/jobs            (existe sous /automation/jobs)
GET  /api/v1/scheduler/jobs/{job_id}
POST /api/v1/scheduler/jobs/{job_id}/pause|resume|cancel

GET  /api/v1/privileges/status
GET  /api/v1/privileges/methods
POST /api/v1/privileges/request
POST /api/v1/privileges/revoke
GET  /api/v1/privileges/history
```

Chaque route : authentification Bearer, RBAC, validation, audit. Jamais d'endpoint privilégié exposé aux clients non authentifiés.

## 13. Modèles de base proposés

| Modèle | Contenu |
|---|---|
| `tool_health_checks` | tool_id, checked_at, status, version, reason, details |
| `tool_install_proposals` | tool_id, package, source officielle, dépendances, disque estimé, risques, commande proposée, statut |
| `mission_plan_steps` (optionnel) | mission_id, step_id, agent, outil, arguments validés, statut (le plan JSON existe déjà dans `missions.plan`) |
| `scheduled_jobs` (extension) | priority, depends_on, mode, recurrence, mission_id, paused, retry_policy |
| `privilege_sessions` | username, method, granted_at, expires_at, revoked, operation_fingerprint (**aucun secret**) |
| `privilege_requests` | opération, outil, permission, méthode, justification, décision, approbation |
| `execution_resource_metrics` | task_id, cpu_ms, rss_mb, duration_ms, tool_id |

Réutilisés : `missions`, `mission_tasks`, `mission_checkpoints`, `agent_messages`, `approval_requests`, `audit_logs`, `tool_invocations`, `credential_store`, `tool_states`.

## 14. Plan d'intégration frontend

| Section demandée | Page existante | Extension |
|---|---|---|
| Kali Tools Center | Outils & ressources | catégories, santé, dépendances, propositions d'installation (affichage) |
| AI Mission Planner | Missions | création, aperçu de plan, risque, estimation, dry-run, approbation |
| Execution Scheduler | Automatisation | priorités, dépendances, pause/reprise, récurrence, historique |
| Privilege Center | **nouvelle** | méthodes disponibles, statut, expiration, approbations en attente, historique privilégié (jamais de secret) |
| Execution Details | Missions | planned/approved/executed/failed/verified clairement distincts |

## 15. Modèle de menace

| Menace | Mitigation |
|---|---|
| Capture du mot de passe sudo par le web | jamais transmis au frontend ; dialogue système local (polkit/PTY) |
| Injection dans un terminal PTY | PTY local réservé à sudo interactif ; aucune frappe automatique de credentials |
| Mot de passe dans logs/argv/env/SQLite | interdit et testé ; seul le résultat de l'authentification est journalisé |
| Escalade par sudoers trop large | règles à moindre privilège recommandées, jamais appliquées automatiquement |
| Rejeu d'une approbation | approbation liée à l'empreinte exacte de l'opération + expiration |
| Contournement par l'IA | politique déterministe avant toute exécution ; catégorie D rejetée |
| Exécution parallèle privilégiée | verrou unique + sessions expirables |
| Outil malveillant / sortie piégée | parseurs bornés, contenu traité comme données, validation de sortie |
| Fausse boîte de dialogue d'authentification | interdiction de formulaire web d'authentification privilégiée |
| Redémarrage pendant opération sensible | aucune reprise automatique sans revalidation |

## 16. Stratégie 8 Go

- Réutilisation des profils LIGHT/STANDARD/ADVANCED et du sémaphore existants.
- 2 tâches légères max, 1 lourde ; outils lourds séquentiels ; LLM local désactivé par défaut si RAM insuffisante.
- Chargement à la demande, inspection des outils à la demande, pagination, cache TTL, SQLite.
- Pas de Kubernetes, Redis, ni de services obligatoires supplémentaires.

## 17. Stratégie de tests

| Niveau | Tests |
|---|---|
| Unitaires | détection d'outils, versions, registre, validation d'arguments, planification, priorités, évaluation de permissions, expiration de session, estimation de ressources |
| Intégration | Tool Manager ↔ exécuteur, Planner ↔ orchestrateur, Scheduler ↔ missions, Privilege Manager ↔ authentification locale (avec substituts en test), frontend ↔ API |
| Sécurité | exécution d'outil non autorisée, cible hors périmètre, injection de commande, arguments invalides, escalade, fuite de mot de passe, expiration, requêtes privilégiées concurrentes, contournement d'approbation, injection de prompt, sortie malveillante, intégrité d'audit |
| Performance | 8 Go, outil lourd, opérations légères concurrentes, file saturée, redémarrage, mission longue, annulation |

Aucun test de sécurité contre une infrastructure sans autorisation ; données de test explicitement fictives.

## 18. Feuille de route détaillée

| Phase | Contenu | Critères d'acceptation |
|---|---|---|
| 0 | Ce document | Validé |
| 1 | Kali Tool Manager (catégories, santé, historique) | Fiches complètes, santé persistée, aucun outil supposé installé |
| 2 | Registre + compatibilité + propositions d'installation | Statut compatible/incompatible expliqué, aucune installation |
| 3 | Mission Planner (contrats, estimation, aperçu, dry-run) | Plan Pydantic valide, dry-run sans exécution, refus hors périmètre |
| 4 | Moteur d'autorisation hybride (A/B/C/D) | Décision déterministe testée, catégorie D rejetée, auth ≠ autorisation |
| 5 | Privilege Manager (polkit, PTY, sessions, audit) | Aucun secret stocké/journalisé, sessions expirantes, refus hors local |
| 6 | Execution Scheduler (priorités, dépendances, pause, récurrence, reprise) | Statuts persistés, revalidation après redémarrage, anti-doublons |
| 7 | Execution Intelligence + Resource Manager | Sélection d'outil expliquée, conflits détectés, limites respectées |
| 8 | Intégration frontend (5 sections) | Données réelles, statuts non confondus, aucun secret affiché |
| 9 | Intégration base (migrations Alembic) | Migration avec `server_default`, copie de sécurité, tests verts |
| 10 | Tests de sécurité et validation | Suite complète verte, audit plateforme sans critique |
| 11 | Documentation et déploiement | Docs à jour, déploiement Kali validé |

Chaque phase a ses fichiers, dépendances, tests et critères d'acceptation détaillés dans son plan ; **aucune n'est implémentée sans approbation explicite**.

## 19. Risques et recommandations

| Risque | Gravité | Recommandation |
|---|---|---|
| Fausse impression d'authentification sudo via le web | critique | polkit/PTY local uniquement, pas de formulaire de mot de passe privilégié |
| Complexité excessive du planner | moyenne | réutiliser l'orchestrateur existant, contrat Pydantic simple |
| Duplication scheduler/automation | moyenne | extension de `scheduled_jobs` |
| Modifications de missions existantes | moyenne | ajout du statut SCHEDULED avec transitions testées, non-régression |
| Outils Kali absents sur Windows | faible | déclaration honnête, tests sur la branche indisponible |
| Dépendance polkit dans les tests | moyenne | substituts d'authentification en test, jamais de vrai sudo |
| Ressources insuffisantes | moyenne | profils existants + file |

## 20. Fichiers qui seraient créés/modifiés (phases futures)

**À créer** : `backend/kali_tools/{compatibility,health,install_proposals}.py`, `backend/orchestration/{mission_plan,resource_estimation,replanning}.py`, `backend/automation/{queue,recurrence,recovery}.py`, `backend/privileges/{manager,polkit,terminal,authorization,audit}.py`, `backend/execution_intelligence.py`, `frontend/src/components/{KaliToolsCenter,PrivilegeCenter}.tsx` (ou extensions), migrations Alembic, tests dédiés (`test_kali_tools.py`, `test_mission_planner.py`, `test_scheduler_queue.py`, `test_privileges.py`, `test_authorization_hybrid.py`, `test_execution_intelligence.py`).

**À modifier** : `backend/tools/manager.py`, `backend/tools/registry.py` (catégories), `backend/contracts/missions.py` (statut SCHEDULED), `backend/automation/{jobs,scheduler}.py`, `backend/api/{app.py,schemas.py}`, `backend/api/routers/{tools,missions,automation,equipment}.py`, `backend/database/models.py`, `backend/security/rbac.py` (permissions de privilège), `frontend/src/{App.tsx,types.ts,components/*}`, `PROJECT_STATUS.md`.

## Checklist d'approbation pour la Phase 1

- [ ] Architecture des quatre modules validée.
- [ ] Conception polkit/PTY validée (aucun mot de passe côté web, sessions sans secret).
- [ ] Moteur d'autorisation hybride A/B/C/D validé.
- [ ] Extension de `scheduled_jobs` acceptée (plutôt qu'un nouveau planificateur).
- [ ] Ajout du statut de mission `SCHEDULED` accepté.
- [ ] Modèles de base additionnels acceptés (`tool_health_checks`, `tool_install_proposals`, `privilege_sessions`, `privilege_requests`, `execution_resource_metrics`).
- [ ] Ordre des phases accepté ; **seules les phases explicitement approuvées seront implémentées**.
