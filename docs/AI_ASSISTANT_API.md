# AI ASSISTANT API

> Phase 0 : état réel des endpoints IA et correspondance avec l'API cible demandée.

## Existant (réel)

| Méthode | Chemin | Rôle | Permission |
|---|---|---|---|
| POST | `/api/v1/ai/chat` | chat ancré (RAG + mémoire), `conversation_id` | read |
| GET | `/api/v1/ai/providers` | catalogue sans clé | read |
| GET | `/api/v1/ai/settings` | état des fournisseurs | read |
| PUT/DELETE | `/api/v1/ai/settings/{provider}` | clé/modèle/URL (chiffrés) | configure |
| GET | `/api/v1/ai/memory` | aperçu des 3 couches | read |
| GET | `/api/v1/ai/conversations` | liste agrégée | read |
| GET | `/api/v1/ai/conversations/{id}` | messages | read |
| GET/POST | `/api/v1/knowledge/documents` | base documentaire | read/analyze |
| GET | `/api/v1/knowledge/search?q=` | recherche RAG | read |

## Cible `/assistant/*` (Phase 1+) et correspondance

| Endpoint demandé | Implémentation prévue |
|---|---|
| `POST /assistant/chat` | façade `assistant.py` : intention → contexte → raisonnement → garde-fous → orchestrateur si mission → synthèse. Réutilise `/ai/chat` pour la partie LLM. |
| `GET /assistant/conversations` | réutilise `/ai/conversations` |
| `GET /assistant/conversations/{id}` | réutilise `/ai/conversations/{id}` |
| `DELETE /assistant/conversations/{id}` | **nouveau** (suppression contrôlée + audit) |
| `GET /assistant/providers` | réutilise `/ai/providers` |
| `GET /assistant/models` | **nouveau** : modèles par fournisseur présents dans le catalogue |
| `POST /assistant/providers/configure` | réutilise `/ai/settings/{provider}` (PUT) |
| `GET /assistant/status` | **nouveau** : fournisseurs configurés, agents disponibles, missions en cours, RAM (Resource Manager) |
| `GET /assistant/memory` | réutilise `/ai/memory` |
| `GET /assistant/tools` | **nouveau** : outils autorisés pour l'utilisateur (Tool Manager + permissions) |

## Contrats

```python
AssistantRequest  { message, conversation_id?, mode, provider?, use_rag, mission_context? }
AssistantResponse { conversation_id, intent, mode, answer, format, sources[], evidence[], mission_id?, mission_status?, provider, model }
ToolCallRequest   { tool_id, args, approval_id?, reason }
```

## Sécurité de l'API

- Authentification Bearer obligatoire sur tous les endpoints (sauf health).
- Permissions RBAC par endpoint (`read`, `analyze`, `scan`, `configure`, `monitor`).
- Limitation de débit : nouvel `SlidingWindowLimiter` dédié à `/assistant/chat` (ex. 30 requêtes/min/utilisateur).
- Validation stricte des entrées (Pydantic), taille de message bornée (4000 caractères).
- Erreurs uniformes sans fuite.
- Temps réel : WebSocket `/ws/events` existant (sous-protocole d'authentification) pour les événements de mission.

## Compatibilité

Les endpoints actuels restent fonctionnels : `/assistant/*` est une façade, pas un remplacement. Aucune rupture pour le frontend existant.
