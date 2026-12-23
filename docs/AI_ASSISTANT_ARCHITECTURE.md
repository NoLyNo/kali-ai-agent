# AI ASSISTANT ARCHITECTURE

> Phase 0 du plan « AI Assistant Engine » : audit réel du dépôt `kali-ai-agent` et conception cible.
> **Aucune implémentation n'a été faite.** Document à valider avant la Phase 1.

## 1. Audit de l'existant (modules IA réellement présents)

| Composant existant | Fichier | Rôle actuel | Réutilisable tel quel |
|---|---|---|---|
| Fournisseurs IA (8) | `backend/knowledge/providers.py` | local déterministe, Ollama, OpenAI, Anthropic, Gemini, Groq, Mistral, OpenRouter ; clés chiffrées en base jamais renvoyées | ✅ oui (ne pas dupliquer) |
| RAG local | `backend/knowledge/rag.py` | embeddings lexicaux hachés (192 dim), cosinus, chunking 900 mots, citations | ✅ oui, extension hybride à prévoir |
| Mémoire | `backend/knowledge/memory.py` | conversation bornée (6 msg / 2400 car.), mémoire opérationnelle (compteurs réels), connaissance | ✅ oui, à étendre (préférences) |
| Chat IA | `backend/api/routers/ai.py` | `POST /ai/chat` (conversation_id), providers, settings, memory, conversations, knowledge | ✅ oui, à étendre |
| Orchestrateur central | `backend/orchestration/core_orchestrator.py` | analyse → plan → moteur → mission persistée → approbations | ✅ oui (l'assistant s'y branche) |
| Analyseur / planificateur | `orchestration/analyzer.py`, `planner.py` | 7 intentions, plans à dépendances | ✅ oui, à étendre aux 16 intentions assistant |
| Contrats | `backend/contracts/` | AgentTask/AgentResult/AgentMessage/Mission | ✅ oui, à compléter (assistant) |
| Exécuteur sécurisé | `backend/tools/executor.py` | whitelist, validation, `shell=False`, limites, audit | ✅ oui (aucun accès direct) |
| Tool Manager | `backend/tools/manager.py` | fiches, kill switch administrateur | ✅ oui |
| Agents (14) | `backend/agents/` | actions réelles par domaine | ✅ oui |
| Interface IA | `frontend/src/components/AIAssistant.tsx` | chat, fournisseurs, clés API, conversation | ✅ oui, à enrichir |

**Manquent réellement** : moteur d'intention à 16 classes, gestionnaire de contexte unifié, moteur de raisonnement structuré, synthétiseur de réponses formel, modes spécialisés (8), garde-fous anti-injection de prompt, façade d'appel d'outils avec permissions/approbation, mémoire de préférences, chargeur de documents, contrats assistant dédiés, API `/assistant/*`.

## 2. Principe directeur

L'assistant est un **client intelligent de l'orchestrateur central** : il ne crée pas un second orchestrateur et n'exécute jamais rien lui-même.

```mermaid
flowchart TB
  U[Demande utilisateur] --> CM[Conversation Manager<br/>(réutilise knowledge/memory)]
  CM --> IU[Intent Understanding<br/>(étend orchestration/analyzer)]
  IU --> CX[Context Manager<br/>mémoire + mission + infra bornés]
  CX --> RE[Reasoning Engine<br/>décisions structurées, sans CoT exposée]
  RE --> MP[Mission Planner<br/>(réutilise orchestration/planner)]
  MP --> SG[Security Guardrails<br/>injection, permissions, périmètre]
  SG --> CO[Central Orchestrator<br/>(existant)]
  CO --> AG[14 agents + exécuteur contrôlé]
  AG --> RV[Result Validator]
  RV --> RS[Response Synthesizer]
  RS --> UI[Interface conversationnelle]
  PP[Provider Manager] -. enrichit .-> RE
  RAG[RAG Knowledge Engine] -. sources .-> CX
```

## 3. Arborescence cible (adaptée au dépôt réel)

Le prompt demande `backend/app/ai_assistant/...` ; le dépôt réel n'a pas de dossier `app/` : le module sera **`backend/ai_assistant/`**. Les éléments qui existent déjà sont réutilisés, jamais recopiés.

```
backend/ai_assistant/            # NOUVEAU (Phase 1+)
├── core/
│   ├── assistant.py              # façade : orchestre le parcours complet
│   ├── conversation_manager.py   # FIN : enveloppe knowledge/memory (conversations, reprises)
│   ├── context_manager.py        # NOUVEAU : assemble le contexte borné (conversation, mission, infra, RAG)
│   ├── intent_engine.py          # NOUVEAU : 16 intentions, s'appuie sur analyzer.py pour le périmètre/risque
│   ├── reasoning_engine.py       # NOUVEAU : hypothèses comparées, contradictions, décisions structurées
│   ├── mission_planner.py        # FIN : délègue à orchestration/planner + core_orchestrator
│   └── response_synthesizer.py   # NOUVEAU : 7 formats (conversationnel, analyse, rapport, plan, reco, diagnostic, exécutif)
├── providers/                    # RÉUTILISE backend/knowledge/providers.py
│   └── provider_manager.py       # façade : catalogue, sélection, fallback, métriques (pas de copie des providers)
├── tools/
│   ├── tool_registry.py          # FIN : lit le Tool Manager existant
│   ├── tool_call_manager.py      # NOUVEAU : appels d'outils encadrés (permissions, approbation, audit)
│   ├── tool_validator.py         # RÉUTILISE les validateurs de l'exécuteur
│   └── tool_permissions.py       # NOUVEAU : mapping outil → permission RBAC
├── memory/
│   ├── conversation_memory.py    # RÉUTILISE knowledge/memory.py
│   ├── preference_memory.py      # NOUVEAU (table user_preferences)
│   ├── infrastructure_memory.py  # RÉUTILISE operational_memory
│   └── security_memory.py        # RÉUTILISE knowledge memory + incidents
├── rag/
│   ├── document_loader.py        # NOUVEAU : .txt/.md/.log (extraction PDF/Docx = dépendance optionnelle)
│   ├── document_processor.py     # NOUVEAU : nettoyage, taille max, provenance
│   ├── chunking.py               # RÉUTILISE chunk_text
│   ├── retriever.py              # RÉUTILISE search (hybride = extension)
│   └── knowledge_engine.py       # NOUVEAU : ingestion + recherche + citations
├── guardrails/
│   ├── input_guard.py            # NOUVEAU : taille, encodage, contenu refusé
│   ├── output_guard.py           # NOUVEAU : secrets, statuts de vulnérabilité, distinction fait/hypothèse
│   ├── prompt_injection_guard.py # NOUVEAU : détection d'instructions dans les contenus externes
│   ├── permission_guard.py       # NOUVEAU : jamais de permission ajoutée par l'assistant
│   └── safety_policy.py          # NOUVEAU : règles centrales (12 règles du prompt)
├── modes/                        # NOUVEAU : 8 modes (contexte et outils réduits, jamais élargis)
├── contracts/                    # ÉTEND backend/contracts/ : assistant_request/response/conversation/tool_call
└── services/
    ├── assistant_service.py      # NOUVEAU : logique métier de la façade
    ├── provider_service.py       # FIN : ai.py (settings/providers)
    └── knowledge_service.py      # FIN : ai.py (knowledge)
```

## 4. Flux d'une demande (cible)

1. `POST /assistant/chat` authentifié + rate limit.
2. Conversation Manager : récupère/crée la conversation, historique borné.
3. Intent Engine : 16 intentions ; si UNKNOWN → question de clarification.
4. Context Manager : contexte borné (derniers messages, mission en cours, compteurs infra, extraits RAG pertinents, sources datées).
5. Reasoning : décision structurée (intention, hypothèses, informations manquantes, action proposée).
6. Guardrails : injection de prompt dans les contenus, permissions, périmètre, secrets.
7. Si une mission est nécessaire : Mission Planner → Central Orchestrator (existant) → agents.
8. Response Synthesizer : format choisi, conclusions avec sources/preuves, distinction fait / hypothèse / recommandation.

## 5. Contrats proposés (extraits)

```python
class AssistantRequest(BaseModel):
    message: str
    conversation_id: str | None = None
    mode: AssistantMode = AssistantMode.GENERAL
    provider: str | None = None
    use_rag: bool = True
    mission_context: str | None = None   # mission_id éventuellement lié

class AssistantIntent(str, Enum):
    NETWORK_DISCOVERY = "NETWORK_DISCOVERY"
    NETWORK_ANALYSIS = "NETWORK_ANALYSIS"
    NETWORK_MONITORING = "NETWORK_MONITORING"
    SECURITY_AUDIT = "SECURITY_AUDIT"
    VULNERABILITY_ANALYSIS = "VULNERABILITY_ANALYSIS"
    CONFIGURATION_AUDIT = "CONFIGURATION_AUDIT"
    CONFIGURATION_GENERATION = "CONFIGURATION_GENERATION"
    INCIDENT_ANALYSIS = "INCIDENT_ANALYSIS"
    INCIDENT_RESPONSE = "INCIDENT_RESPONSE"
    THREAT_HUNTING = "THREAT_HUNTING"
    FIREWALL_ANALYSIS = "FIREWALL_ANALYSIS"
    ACTIVE_DIRECTORY_AUDIT = "ACTIVE_DIRECTORY_AUDIT"
    REPORT_GENERATION = "REPORT_GENERATION"
    KNOWLEDGE_QUERY = "KNOWLEDGE_QUERY"
    GENERAL_ASSISTANCE = "GENERAL_ASSISTANCE"
    UNKNOWN = "UNKNOWN"

class AssistantResponse(BaseModel):
    conversation_id: str
    intent: AssistantIntent
    mode: AssistantMode
    answer: str
    format: str                       # conversational | analysis | report | action_plan | recommendation | diagnostic | executive
    sources: list[str] = []
    evidence: list[dict] = []
    mission_id: str | None = None
    mission_status: str | None = None
    provider: str
        model: str = ""
```

## 6. Décisions proposées (à valider)

1. **Ne pas dupliquer** providers, mémoire, RAG, orchestrateur : l'assistant les compose.
2. Créer uniquement les briques manquantes (intent étendu, contexte, raisonnement, synthèse, guardrails, modes, contrats).
3. Toute action réseau passe par une mission du Central Orchestrator (approbations et périmètre existants).
4. L'assistant fonctionne sans LLM (fournisseur local déterministe) ; le LLM enrichit la formulation, jamais les décisions de sécurité.
5. `CONFIGURATION_GENERATION` produit une proposition de configuration en texte, **jamais appliquée** automatiquement.
