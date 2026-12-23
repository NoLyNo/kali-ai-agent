# MULTI-AGENT DESIGN

## Composants
- **Orchestrateur** (`backend/agents/orchestrator.py`) : point d'entrée unique. Il refuse tout couple agent/action hors liste blanche, crée la `Task`, charge l'agent à la demande, l'exécute, persiste le `AgentRun` (trace_id, durée, entrée/sortie, statut) et émet un événement.
- **Registre** (`registry.py`) : table nom → (module, classe). Le chargement est différé (import à la demande) pour la RAM.
- **Agents** (`backend/agents/*_agent.py`) : sous-classes de `BaseAgent` avec `name`, `actions`, `required_permission` et `execute(db, message)`.

## Cycle de vie d'un dispatch
```
POST /tasks {agent, action, payload}
  → RBAC (permission scan)
  → Orchestrator.dispatch
      → liste blanche agent/action
      → Task(status=running) + trace_id
      → import lazy de l'agent
      → Agent.handle(AgentMessage) → AgentResult(ok|denied|error)
      → AgentRun persisté + Task(status=completed|denied|failed)
      → audit + événement agent.completed
```

## Boucle autonome
`AutonomyEngine` enchaîne discovery → scan des hôtes autorisés → corrélation → détection, en thread, avec drapeau d'arrêt vérifié entre chaque étape et pendant l'attente. Chaque étape passe par l'orchestrateur (donc traçable).

## 14 agents
Voir `AGENTS.md` à la racine.

## Principes
- Aucun agent n'exécute de commande arbitraire ni ne contourne l'exécuteur.
- Toute erreur est retournée telle quelle (`status=error`), jamais masquée.
- Les agents qui dépendent d'outils absents renvoient `unavailable` avec la raison.
