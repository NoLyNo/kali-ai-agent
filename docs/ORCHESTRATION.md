# ORCHESTRATION

État du moteur d'orchestration hybride (Python Custom Engine + LangGraph optionnel).

## Composants livrés

| Module | Rôle |
|---|---|
| `backend/contracts/` | Contrats Pydantic : `BaseAgentContract` (adaptateur des 14 agents), `AgentTask`, `AgentResult`, `AgentMessage` (payload data-only), machine à états des missions |
| `backend/orchestration/task_manager.py` | Missions persistées, tâches avec dépendances/priorités/tentatives, checkpoints, reprise, annulation |
| `backend/orchestration/agent_router.py` | Routage capacité → agent sans charger les agents en mémoire |
| `backend/orchestration/events.py` | Messages d'agents structurés persistés + publiés sur le bus |
| `backend/orchestration/analyzer.py` | Analyse déterministe de la demande (intention, cible, périmètre, risque, permissions) |
| `backend/orchestration/planner.py` | Décomposition en tâches avec dépendances, critères de réussite et conditions d'arrêt |
| `backend/orchestration/engine_selector.py` | Choix traçable du moteur (règles déterministes, repli Python si LangGraph absent) |
| `backend/orchestration/core_orchestrator.py` | Analyse → plan → moteur → mission persistée → approbation si risque élevé |
| `backend/orchestration/execution_engine.py` | Porte obligatoire : politique → périmètre → permissions → approbation → exécution → audit |
| `backend/orchestration/python_engine.py` | Exécution dépendance-aware, reprise après interruption, validateur de résultat |
| `backend/orchestration/langgraph_engine.py` | Moteur LangGraph expérimental (non validé tant que `langgraph` n'est pas installé) |
| `backend/orchestration/runner.py` | Exécution en thread, arrêt coopératif, une mission à la fois |

## Agents pilotes (Phase 6)
`NetworkDiscoveryAgent` (découverte), `VulnerabilityAnalysisAgent` (vulnérabilités), `ReportingAgent` (rapports) sont validés de bout en bout à travers le moteur : plan → exécution → résultat structuré persisté.

## API
```
POST /api/v1/missions                     # soumettre (analyse + plan + moteur)
GET  /api/v1/missions                     # historique
GET  /api/v1/missions/{id}                # détail + tâches + résultats + checkpoint
POST /api/v1/missions/{id}/run            # exécuter / reprendre
POST /api/v1/missions/{id}/stop           # arrêt coopératif (mission PAUSED)
POST /api/v1/missions/{id}/cancel          # annulation
GET  /api/v1/missions/engines             # état des moteurs
GET  /api/v1/missions/runner-status       # exécution en cours
```

## Garanties
- Aucune mission sans analyse validée et plan en liste blanche.
- Aucune tâche sans les quatre vérifications (politique, périmètre, permission, approbation).
- Tout résultat est structuré et persistant ; l'échec est enregistré, jamais masqué.
- Le moteur LangGraph ne remplace jamais le moteur Python : il est optionnel et explicitement tracé.

## Coordinateurs (Phase 7)
| Coordinateur | Domaines couverts | Agents |
|---|---|---|
| Red Team | red | Scanner, Vulnérabilités, AD |
| Blue Team | blue | Supervision, Détection, Pare-feu, Réponse à incident |
| Purple Team | purple + core | Conformité, Conseiller IA, Rapports, Connaissances |
| Network Administration | netadmin | Découverte, Audit de configuration, Architecte |

Chaque agent appartient à exactement un coordinateur (14/14 vérifié) ; les missions enregistrent les coordinateurs impliqués.

## Mémoire IA (Phase 8)
- Conversation : historique borné par conversation (`conversation_messages`), injecté dans le prompt.
- Opérationnelle : compteurs réels (missions, incidents, findings, alertes, sauvegardes).
- Connaissances : RAG lexical local existant.
- API : `GET /ai/memory`, `GET /ai/conversations`, `GET /ai/conversations/{id}` ; aucun modèle d'embedding chargé en permanence.

## Interface Missions (Phase 9)
Section « Missions » du dashboard : soumission analysée, liste, détail (plan, dépendances, statuts, tentatives, erreurs, résultats, checkpoint), approbation/rejet, démarrage, arrêt coopératif, annulation, rafraîchissement live.

## Clôture (Phase 10)
- Tests de sécurité transverses (`tests/test_platform_abuse.py`) : accès non authentifié refusé sur 8 endpoints, RBAC viewer sur actions sensibles, JWT altéré, injection SQL inoffensive, traversée de chemin sur le téléchargement de rapports, upload hors limite.
- Optimisation vérifiée : index sur les colonnes chaudes (`alerts.host_id`, `security_events.event_type`, `findings.host_id`, `monitor_samples.host_id`, `config_backups.host_id`) prouvés utilisés par `EXPLAIN QUERY PLAN`.
- État final du plan : toutes les phases livrées. LangGraph a ensuite été installé et validé sur l'hôte : la mission « audit réseau complet » s'exécute réellement via le graphe de workflows (15 tests d'orchestration verts, suite complète 113 passed). Le moteur reste optionnel : sans `langgraph`, le repli Python est automatique et tracé.
