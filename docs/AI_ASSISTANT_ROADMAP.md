# AI ASSISTANT ROADMAP

> Phase 0 : plan de développement en 11 phases avec critères d'acceptation. Chaque phase doit laisser la suite de tests verte.

| Phase | Contenu | Réutilise | Critères d'acceptation |
|---|---|---|---|
| **0** | Ce document + 6 autres (audit) | tout l'existant | Validé par vous |
| **1** | Assistant Core + Conversation Manager | `knowledge/memory.py`, `ai.py` | Un message crée une conversation persistée, bornée, supprimable ; aucun agent chargé inutilement |
| **2** | Intent Understanding (16 intentions) + Context Manager | `orchestration/analyzer.py` | Cas de test par intention ; UNKNOWN → question de clarification ; le contexte est borné et daté |
| **3** | AI Provider Manager (façade) + métriques | `knowledge/providers.py` | Sélection, fallback et latence mesurés ; local fonctionne sans clé ; clés jamais exposées |
| **4** | Reasoning Engine + Mission Planner | `orchestration/planner.py` | Décision structurée (hypothèses, manques) ; plan transmis à l'orchestrateur ; sans LLM |
| **5** | Connexion Central Orchestrator | `core_orchestrator`, `runner` | Une demande d'audit crée et exécute une mission approuvée ; statut et résultats renvoyés dans la réponse |
| **6** | Tool Calling + Guardrails | `tools/manager`, exécuteur, `contracts/messages.py` | Appel d'outil refusé hors permission ; injection de prompt neutralisée ; secrets filtrés |
| **7** | Memory Manager (4 couches) | mémoire existante + `user_preferences` | Préférences persistées ; suppression auditée ; données d'infra datées |
| **8** | RAG Knowledge Engine (hybride) | `knowledge/rag.py` | Hit rate mesuré sur jeu doré ; max 5 extraits ; balisage [DOCUMENT] ; citations |
| **9** | 8 modes spécialisés | guardrails | Chaque mode limite le contexte/outils mais n'élargit jamais les permissions |
| **10** | Interface conversationnelle | `AIAssistant.tsx` | Sélection mode/modèle, mission en cours, arrêt, historique, export |
| **11** | Tests, sécurité, optimisation | pytest | Suite complète verte, audit plateforme sans critique, RAM stable |

## Tests obligatoires (mapping)

| Test demandé | Phase | Existant |
|---|---|---|
| Conversationnel | 1 | ✅ partiellement (test ai memory) |
| Compréhension d'intention | 2 | ❌ à créer (16 intentions) |
| Gestion du contexte | 2 | ❌ à créer |
| Sélection fournisseur / fallback / sans LLM | 3 | ✅ partiel (test providers local) |
| Mémoire | 7 | ✅ partiel (test ai memory) |
| RAG + citations | 8 | ✅ partiel (test knowledge search) |
| Appel d'outil + permission | 6 | ✅ exécuteur testé ; à compléter côté assistant |
| Injection de prompt | 6 | ❌ à créer |
| Coordination orchestrateur | 5 | ✅ missions testées ; à lier à l'assistant |
| Annulation de mission | 5 | ✅ runner stop testé |
| Erreurs | 11 | ✅ gestion homogène |
| RAM | 11 | ✅ Resource Manager (test throttling) |

## Limites assumées dès la conception
- Aucun entraînement de modèle ; « raisonnement » = règles déterministes + éventuellement LLM pour la formulation.
- RAG lexical/hybride par défaut (pas d'embeddings neuronaux permanents) pour tenir en 8 Go.
- L'exploitation offensive reste hors périmètre (laboratoire isolé requis).
