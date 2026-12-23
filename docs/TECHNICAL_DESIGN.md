# TECHNICAL DESIGN

## Pile technique
- **Backend** : Python 3.11+, FastAPI, SQLAlchemy 2, Pydantic v2, Uvicorn (1 worker), SQLite (WAL) ou PostgreSQL.
- **Frontend** : React 18, TypeScript strict, Tailwind CSS, Recharts, Vite.
- **IA** : couche d'abstraction maison (local déterministe, Ollama, OpenAI, Anthropic, Gemini, Groq, Mistral, OpenRouter) + RAG lexical local.
- **Migrations** : Alembic. **Tests** : pytest (backend), Vitest + Testing Library (frontend).

## Modules backend
`core` (config/logs/erreurs/événements) · `database` (modèles/session) · `security` (auth, RBAC, secrets, politique, rate limit, MFA, YARA) · `tools` (specs, validateurs, parseurs, exécuteur, registre, manager) · `scanners`, `network`, `monitoring`, `detection`, `vulnerabilities`, `backups`, `knowledge` (RAG + fournisseurs), `recommendations`, `reporting`, `agents` (14 + orchestrateur), `autonomy`, `assessments`, `automation`, `soc`, `resources`.

## Flux d'une requête
1. FastAPI valide la requête (Pydantic) et applique les dépendances RBAC (JWT → session → permission).
2. Le routeur appelle un moteur ou l'orchestrateur d'agents.
3. L'orchestrateur vérifie agent/action autorisés, crée `Task`, exécute l'agent, enregistre `AgentRun`, audite.
4. Les outils passent par l'exécuteur contrôlé (liste blanche → validation → périmètre → permissions → état admin → porte de ressources → subprocess borné → `ToolInvocation`).
5. Les résultats sont persistés avec provenance ; les événements temps réel sont diffusés via le bus interne → WebSocket.

## Frontend
Application à sections (état React, sans routeur pour l'instant) : client API typé avec gestion centralisée des 401 (déconnexion propre), WebSocket par sous-protocole avec reconnexion en back-off, composants par domaine.

## Contraintes 8 Go
Un seul worker, agents chargés à la demande, bus d'événements en processus (Redis optionnel), un outil lourd à la fois via le Resource Manager (profils LIGHT/STANDARD/ADVANCED), limites CPU/RAM par outil, concurrence plafonnée.
