# PHASE 0 — Orchestration hybride : audit et conception

> Document de conception pour le moteur d'orchestration multi-agents hybride (Python Custom Engine + LangGraph).
> **Aucun code n'a été modifié, aucun scan réseau exécuté.** Ce document attend votre approbation avant la Phase 1.

---

## 1. Audit technique du dépôt

Projet existant : `kali-ai-agent` (FastAPI + SQLAlchemy 2 + React/TS), 8 Go de RAM, Windows hôte + VM Kali Linux.

**Déjà présent et réutilisable :**

| Composant | Emplacement | État |
|---|---|---|
| Orchestrateur central | `backend/agents/orchestrator.py` | Fonctionnel : liste blanche agent/action, `Task` + `AgentRun`, audit, événements |
| Contrats d'agents | `backend/agents/base.py` | `AgentMessage` / `AgentResult` en dataclasses (pas Pydantic) |
| Registre d'agents lazy | `backend/agents/registry.py` | 14 agents chargés à la demande |
| Event bus | `backend/core/events.py` | Interne asyncio + historique + WebSocket |
| Task Manager | modèles `Task`, `TaskEvent`, `AgentRun` | États en chaînes, pas de machine à états formelle |
| Boucle autonome | `backend/autonomy/engine.py` | Thread + drapeau d'arrêt, cycles bornés |
| Campagnes | `backend/assessments/campaigns.py` | Approbations humaines, exécution tracée |
| Planificateur | `backend/automation/{jobs,scheduler}.py` | Tâches persistantes, dry-run |
| Resource Manager | `backend/resources/manager.py` | Profils 8 Go, sémaphore, seuil RAM |
| Exécution sécurisée | `backend/tools/executor.py` + `security/policy.py` | Liste blanche, `shell=False`, timeouts, limites, audit |
| IA multi-fournisseurs | `backend/knowledge/providers.py` | 8 fournisseurs + local déterministe |
| Mémoire/RAG | `backend/knowledge/rag.py` + tables knowledge | RAG lexical local |
| Base | 29 tables, 6 migrations Alembic | SQLite WAL, PostgreSQL supporté |
| Tests | 71 backend (pytest) + 9 frontend (Vitest) | Tous verts |

**Absent :** LangGraph/LangChain (non installés), notion de `Mission`, machine à états formelle, coordinateurs, Engine Selector, contrats Pydantic, checkpoints de workflow, validation/synthèse de résultats dédiées.

## 2. Architecture actuelle

```mermaid
flowchart LR
  UI[React Dashboard] -->|REST| API[FastAPI Routers]
  API --> ORCH[Orchestrator.dispatch]
  ORCH --> REG[Agent Registry lazy]
  REG --> A14[14 Agents]
  A14 --> EXEC[Controlled Executor]
  EXEC --> TOOLS[27 ToolSpecs]
  EXEC --> RES[Resource Manager]
  ORCH --> DB[(SQLite: Task, AgentRun, AuditLog)]
  ORCH --> BUS[Event Bus] --> WS[WebSocket /ws/events]
  AUTO[Autonomy / Campaigns / Scheduler] --> ORCH
```

Caractéristiques : un seul niveau d'orchestration, dispatch synchrone d'un agent, pas de plan multi-étapes, pas de coordinateurs.

## 3. Architecture cible

```mermaid
flowchart TB
  REQ[Demande administrateur] --> CA[Central Orchestrator]
  CA --> RA[Request Analyzer]
  CA --> PL[Mission Planner]
  CA --> ES[Engine Selector]
  ES -->|simple| PY[Python Custom Engine]
  ES -->|complexe| LG[LangGraph Engine]
  PL --> TM[Task Manager]
  PY --> TM
  LG --> TM
  TM --> AR[Agent Router]
  AR --> C1[Red Team Coordinator]
  AR --> C2[Blue Team Coordinator]
  AR --> C3[Purple Team Coordinator]
  AR --> C4[Network Admin Coordinator]
  C1 --> AG[14 agents existants + futurs]
  C2 --> AG
  C3 --> AG
  C4 --> AG
  AG --> EX[Secure Execution Engine]
  EX --> TR[Tool Registry 27 outils]
  TM --> SM[State Manager]
  SM --> DB[(Mission, Task, Checkpoint, Evidence)]
  AG --> RV[Result Validator]
  RV --> RS[Response Synthesizer]
  RS --> API[FastAPI /api/v1/missions]
  TM --> EB[Event Bus] --> WS[WebSocket]
```

## 4. Comparaison existant / cible

| Élément cible | Existant | Décision proposée |
|---|---|---|
| Central Orchestrator | `orchestrator.py` minimal | **Étendre** (garder `dispatch` comme brique d'exécution) |
| Request Analyzer | absent | **Créer** (règles déterministes, sans LLM obligatoire) |
| Mission Planner | absent | **Créer** (graphe de tâches JSON, dépendances) |
| Agent Router | registre + liste blanche | **Étendre** le registre avec capacités/domaines |
| Task Manager | `Task`/`AgentRun` | **Étendre** :Mission, dépendances, priorités, tentatives |
| State Manager | état en mémoire (autonomie) | **Créer** checkpoints persistants (reprise après redémarrage) |
| Result Validator | partiel (statuts de vulnérabilités) | **Créer** (preuves, doublons, incohérences) |
| Response Synthesizer | rapports IA | **Étendre** |
| 4 coordinateurs | aucun | **Créer** comme couches de routage au-dessus des 14 agents |
| Python Engine | orchestrator + thread | **Extraire** dans un moteur dédié |
| LangGraph Engine | absent | **Ajouter** en option (dépendance lourde, à valider) |
| Engine Selector | absent | **Créer** (règles déterministes configurables) |
| Contrats Pydantic | dataclasses | **Ajouter** sans casser les agents existants (adaptateurs) |
| Permissions 7 niveaux | RBAC 4 rôles + permissions | **Mapper** les niveaux sur l'existant |
| Event Bus | `core/events.py` | **Réutiliser** tel quel |

## 5. Diagrammes de cycle de vie

```mermaid
stateDiagram-v2
  [*] --> PENDING
  PENDING --> PLANNING
  PLANNING --> WAITING_APPROVAL
  PLANNING --> READY
  WAITING_APPROVAL --> READY : approbation
  WAITING_APPROVAL --> CANCELLED : rejet
  READY --> RUNNING
  RUNNING --> PAUSED : pause
  PAUSED --> RUNNING : reprise
  RUNNING --> VALIDATING
  VALIDATING --> COMPLETED
  VALIDATING --> FAILED
  RUNNING --> FAILED
  RUNNING --> CANCELLED
  PAUSED --> CANCELLED
  FAILED --> PLANNING : reprise éligible
  COMPLETED --> [*]
  CANCELLED --> [*]
```

```mermaid
sequenceDiagram
  participant U as Admin
  participant CA as Central Orchestrator
  participant RA as Request Analyzer
  participant PL as Planner
  participant ES as Engine Selector
  participant TM as Task Manager
  participant AG as Agent(s)
  participant EX as Executor
  participant DB as State Manager
  U->>CA: POST /missions {objective, scope}
  CA->>RA: analyze()
  RA-->>CA: intent, risk, permissions
  CA->>PL: plan()
  PL-->>CA: tasks + dependencies
  CA->>ES: select(plan)
  ES-->>CA: python | langgraph (tracé)
  CA->>TM: submit(plan)
  TM->>AG: dispatch(task)
  AG->>EX: tool(argv validé)
  EX-->>AG: ToolResult
  AG-->>TM: AgentResult
  TM->>DB: checkpoint(mission, task, evidence)
  TM-->>CA: aggregated results
  CA-->>U: synthèse
```

```mermaid
erDiagram
  USER ||--o{ SESSION_TOKEN : owns
  USER ||--o{ AUDIT_LOG : acts
  MISSION ||--o{ TASK : contains
  TASK ||--o{ AGENT_RUN : executes
  TASK ||--o{ MISSION_CHECKPOINT : checkpoints
  MISSION ||--o{ APPROVAL_REQUEST : requires
  HOST ||--o{ SERVICE : exposes
  HOST ||--o{ FINDING : has
  FINDING ||--o{ RECOMMENDATION : gets
  HOST ||--o{ CONFIG_BACKUP : saves
  CONFIG_BACKUP ||--o{ CONFIG_DIFF : compares
  HOST ||--o{ SECURITY_INCIDENT : concerns
  ATTACK_PATH }o--|| HOST : targets
  SECURITY_EVENT }o--o{ SECURITY_INCIDENT : correlated
```

## 6. Contrats des agents (proposition Pydantic, à valider)

```python
class AgentCapability(BaseModel):
    name: str                 # "network_discovery", "cve_correlation"...
    domain: str               # red | blue | purple | netadmin | core
    risk_level: Literal["low", "medium", "high", "critical"]

class BaseAgentContract(BaseModel):
    agent_id: str
    agent_name: str
    domain: str
    description: str
    capabilities: list[AgentCapability]
    version: str
    status: Literal["available", "busy", "unavailable", "disabled"]
    permissions: list[str]
    resource_profile: str

class AgentTask(BaseModel):
    task_id: str
    mission_id: str
    agent_id: str
    task_type: str
    priority: int = Field(ge=0, le=9)
    scope: str
    input: dict[str, Any]
    approval: Literal["not_required", "pending", "approved", "rejected"] = "not_required"
    timeout_seconds: int = 30
    correlation_id: str
    created_at: datetime

class AgentResult(BaseModel):
    task_id: str
    agent_id: str
    status: Literal["ok", "denied", "error", "timeout", "unavailable"]
    summary: str
    findings: list[dict] = []
    evidence: list[dict] = []
    recommendations: list[str] = []
    errors: list[str] = []
    execution_time_ms: int
    confidence: float = Field(ge=0, le=1)
    completed_at: datetime

class AgentEvent(str, Enum):
    TASK_CREATED = "TASK_CREATED"
    TASK_ASSIGNED = "TASK_ASSIGNED"
    TASK_STARTED = "TASK_STARTED"
    TASK_COMPLETED = "TASK_COMPLETED"
    TASK_FAILED = "TASK_FAILED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    FINDING_DISCOVERED = "FINDING_DISCOVERED"
    EVIDENCE_SUBMITTED = "EVIDENCE_SUBMITTED"
    AGENT_UNAVAILABLE = "AGENT_UNAVAILABLE"
    MISSION_CANCELLED = "MISSION_CANCELLED"

class AgentMessage(BaseModel):
    message_id: str
    event: AgentEvent
    mission_id: str
    task_id: str | None
    agent_id: str
    payload: dict[str, Any]      # données structurées uniquement
    correlation_id: str
    created_at: datetime
```

Règle : `payload` ne transporte jamais une commande à exécuter. Un agent ne peut pas demander à un autre agent d'exécuter une commande arbitraire : toute exécution repasse par l'executor et sa validation d'arguments.

## 7. Architecture du moteur hybride

```mermaid
flowchart LR
  subgraph Selector
    R[Rules: tasks>1, deps, approval, checkpoint, parallel] --> D{decision}
  end
  D -->|1 agent, 0 dépendance| PE[Python Engine]
  D -->|multi-étapes / conditionnel / reprise| LGE[LangGraph Engine]
  PE --> S[Shared Task Manager + State Manager + Executor]
  LGE --> S
```

- **Règles déterministes et traçables** (configurables dans `configs/orchestration.yaml`) : une mission va sur LangGraph si elle contient ≥ 3 tâches, des dépendances, une approbation humaine, un checkpoint/reprise ou des branches conditionnelles.
- **Python Engine** (obligatoire, sans LLM) : file de tâches avec priorités, dépendances, tentatives bornées, timeout, annulation, reprise.
- **LangGraph Engine** (optionnel) : graphe d'états persisté ; si LangGraph n'est pas installé ou si la RAM est insuffisante, le sélecteur retombe sur le Python Engine et le note dans la trace de mission (`engine_fallback_reason`).
- Aucun LLM n'est requis pour exécuter ni pour sélectionner le moteur.

## 8. Modèle de données (ajouts proposés)

| Table | Rôle |
|---|---|
| `missions` | id, objective, status, engine, risk, scope, owner, requested_at, started_at, finished_at, summary, plan JSON |
| `mission_tasks` | id, mission_id, agent_id, task_type, priority, depends_on JSON, status, attempts, timeout, approval_id, result JSON |
| `mission_checkpoints` | id, mission_id, task_id, state JSON, engine, created_at (reprise) |
| `agent_messages` | id, mission_id, task_id, agent_id, event, payload JSON, correlation_id |
| `agent_capabilities` | agent_id, capability, domain, risk_level (catalogue du routeur) |
| `workflows` / `workflow_checkpoints` | définition LangGraph et points de reprise (si LangGraph activé) |

Réutilisation : `tasks`/`agent_runs` restent la trace d'exécution fine ; `approval_requests` sert aux validations humaines ; `audit_logs`, `tool_invocations`, `evidence` (à créer) restent append-only.

## 9. Modèle de sécurité

- **Niveaux demandés** mappés sur l'existant (RBAC 4 rôles + permissions) : `READ_ONLY`→read ; `DISCOVERY`/`SCAN`→scan ; `SECURITY_AUDIT`→analyze ; `CONTROLLED_VALIDATION`→approve ; `CONFIGURATION_CHANGE`→configure ; `INCIDENT_RESPONSE`→approve+analyze.
- Chaque mission porte un **périmètre autorisé** vérifié côté serveur (PolicyGuard) avant chaque opération, y compris à la reprise.
- Approbations humaines pour toute action intrusive ou changement sensible (mécanisme `ApprovalRequest` existant).
- L'IA ne peut jamais : modifier son code, changer ses permissions, contourner l'executor, confirmer une vulnérabilité sans preuve, modifier la production.
- Arrêt d'urgence : drapeau vérifié entre chaque tâche (modèle de l'autonomie existante) + annulation des tâches en attente.
- Idempotence : les opérations sensibles sont précédées d'une vérification d'état (ex. sauvegarde avant restauration, hash SHA-256).

## 10. Arborescence cible (sans renommage de l'existant)

```
kali-ai-agent/
├── backend/
│   ├── agents/                    # INCHANGÉ : 14 agents + base.py + registry.py
│   ├── orchestration/             # NOUVEAU
│   │   ├── core/                  # orchestrator, analyzer, planner, router, selector, task_manager, state_manager, validator, synthesizer
│   │   ├── coordinators/           # red, blue, purple, netadmin
│   │   ├── engine/                # python_engine.py, langgraph_engine.py
│   │   ├── workflows/             # définitions + checkpoints
│   │   └── events/                # messages Pydantic (réutilise core/events.py)
│   ├── contracts/                 # NOUVEAU : agents.py, tasks.py, messages.py, missions.py
│   ├── execution/                 # RÉUTILISE tools/executor.py + security/policy.py (pas de duplication)
│   ├── intelligence/              # RÉUTILISE knowledge/providers.py + knowledge/rag.py
│   ├── validation/                # NOUVEAU : result_validator.py
│   ├── database/                  # models.py étendu (missions, checkpoints, messages)
│   └── security/                  # inchangé
├── frontend/src/
│   ├── components/                # inchangé (sections actuelles)
│   └── features/orchestration/     # NOUVEAU : Missions, Agents, Approvals, Workflow viewer
├── configs/
│   ├── policy.yaml                # existant
│   ├── agents.yaml                # NOUVEAU : capacités/domaines/risques par agent
│   ├── orchestration.yaml         # NOUVEAU : règles du sélecteur
│   └── resource_profiles.yaml     # NOUVEAU : extrait des profils RAM (source unique)
└── docs/
    └── ORCHESTRATION_PHASE0.md     # ce document
```

Justification : conserver `backend/agents/` et l'API actuelle évite toute régression sur les 71 tests backend et 9 tests frontend. Les nouveaux paquets s'ajoutent au-dessus.

## 11. Dépendances

| Dépendance | Usage | Impact 8 Go | Décision |
|---|---|---|---|
| `langgraph` (+ `langchain-core`) | workflows avancés | ~50-100 Mo Python, pas de modèle | Proposé, **optionnel** : le système fonctionne sans |
| `pydantic` (déjà installé) | contrats | aucun | Réutiliser |
| `mermaid` (front, optionnel) | affichage workflows | négligeable | Plus tard |
| Rien d'autre | — | — | Pas de Redis/Kafka/Kubernetes |

## 12. Plan de développement (phases avec critères d'acceptation)

| Phase | Contenu | Critères d'acceptation |
|---|---|---|
| **0** | Ce document | Validé par vous |
| 1 | Contrats Pydantic + adaptateur vers les agents existants | Les 14 agents continuent de passer les tests existants |
| 2 | Agent Registry enrichi, Event Bus messages, Task Manager (Mission/Task) | Tests : enregistrement, disponibilité, contrats, distribution, dépendances |
| 3 | Central Orchestrator + Planner + Request Analyzer | Plan déterministe pour « audit réseau complet » sans LLM |
| 4 | Python Engine + LangGraph Engine + Selector | Sélection tracée ; fallback Python si LangGraph absent |
| 5 | Secure Execution Engine (réutilise l'executor) | Refus cible hors périmètre, refus tâche non approuvée, arrêt immédiat |
| 6 | 3 agents pilotes (Découverte, Vulnérabilités, Rapports) branchés au nouveau moteur | Exécution réelle, résultats validés et synthèse |
| 7 | 4 coordinateurs | Routage domaine → agent vérifié |
| 8 | AI Provider Manager + mémoire | Changement de fournisseur sans toucher aux agents ; mémoire conversationnelle/opérationnelle |
| 9 | API `/missions` + dashboard | Tests d'intégration + parcours navigateur |
| 10 | Tests complets, sécurité, optimisation | Suite complète verte Windows + Kali, audit plateforme sans critique |

## 13. Risques techniques

| Risque | Gravité | Mitigation |
|---|---|---|
| Duplication de l'orchestrateur existant | haute | Étendre `dispatch`, ne pas réécrire ; tests de non-régression |
| LangGraph instable/volumineux, RAM | moyenne | Optionnel, version épinglée, fallback Python |
| Augmentation de la surface d'attaque (missions, workflows) | haute | Scope revérifié à chaque exécution et reprise, approbations, audit |
| État perdu au redémarrage | moyenne | Checkpoints persistants SQLite (State Manager) |
| Migration de schéma sur la base existante | moyenne | Alembic, copie de sécurité, migrations réversibles |
| Reprise rejouant une action sensible | haute | Idempotence + vérification d'état avant reprise |
| Régression des 80 tests actuels | haute | Phases incrémentales, tests existants exécutés à chaque phase |
| Surcharge de contrats Pydantic | faible | Adaptateurs : les agents existants gardent leur interface |

## 14. Tests et critères d'acceptation

| Test demandé | Existant | À créer |
|---|---|---|
| Enregistrement d'un agent | ✅ registry | test catalogue de capacités |
| Vérification de disponibilité | ✅ tools status | santé agent `/agents/{id}/health` |
| Validation des contrats | partiel | ✅ contrats Pydantic |
| Distribution d'une tâche | ✅ `/tasks` | via Mission |
| Dépendances entre tâches | ❌ | ✅ Task Manager |
| Exécution parallèle contrôlée | partiel (sémaphore) | ✅ moteur Python |
| Sélection du moteur | ❌ | ✅ Engine Selector déterministe |
| Workflow LangGraph | ❌ | ✅ (skip si non installé) |
| Reprise après interruption | ❌ | ✅ checkpoints |
| Gestion des erreurs | ✅ partiel | ✅ tentatives bornées |
| Annulation d'une mission | ✅ autonomie | ✅ Mission cancel |
| Refus opération non autorisée | ✅ policy | à étendre aux missions |
| Refus périmètre invalide | ✅ | à étendre aux missions |
| Validation des preuves | partiel | ✅ Result Validator |
| Fonctionnement sans LLM | ✅ | maintenu |
| Limitation des ressources | ✅ Resource Manager | maintenu |

## Décision attendue

Merci de valider (ou d'ajuster) : l'architecture hybride, les ajouts de tables, l'option LangGraph, et l'ordre des phases. Après votre approbation, je commence la **Phase 1 (contrats Pydantic + BaseAgent)** sans toucher aux fonctionnalités existantes.
