# AI ASSISTANT PROVIDERS

> Phase 0 : audit du gestionnaire multi-fournisseurs existant et plan d'extension. Aucun code écrit.

## État réel (backend/knowledge/providers.py)

| Fournisseur | Type | Modèle par défaut | Clé requise | Page officielle de clé |
|---|---|---|---|---|
| local | déterministe (règles + RAG) | `deterministic-rag-rules-v1` | non | — |
| ollama | local réseau | `llama3.2:3b` | non | ollama.com/download |
| openai | API OpenAI | `gpt-4o-mini` | oui | platform.openai.com/api-keys |
| anthropic | API Anthropic | `claude-3-5-haiku-latest` | oui | console.anthropic.com/settings/keys |
| gemini | Google AI Studio | `gemini-2.5-flash` | oui | aistudio.google.com/app/apikey |
| groq | compatible OpenAI | `openai/gpt-oss-120b` | oui | console.groq.com/keys |
| mistral | compatible OpenAI | `mistral-small-latest` | oui | console.mistral.ai/api-keys |
| openrouter | compatible OpenAI | `meta-llama/llama-3.3-70b-instruct:free` | oui | openrouter.ai/keys |

Mécanismes déjà en place :
- `PROVIDER_CATALOG` : métadonnées déclaratives (modèle, URL de base, présence d'une clé, page d'obtention).
- Clés stockées **chiffrées Fernet** dans `provider_settings`, affichées une seule fois lors de l'obtention, **jamais renvoyées** par l'API.
- Priorité : base (interface) > variables d'environnement (`.env`).
- Fallback : toute erreur de fournisseur renvoie une réponse déterministe locale avec la raison exacte (code HTTP + détail), jamais de fausse réponse LLM.
- Erreurs détaillées et sans secret (ex. `groq API HTTP 404: model_not_found`).
- Test du format de requête Gemini via couche HTTP simulée (aucun appel réseau en test).

## Architecture cible (sans duplication)

```
backend/ai_assistant/providers/provider_manager.py   # façade
        │
        ▼ réutilise
backend/knowledge/providers.py                        # implémentations réelles des 8 fournisseurs
```

`ProviderManager` n'implémente aucun transport : il expose au moteur de raisonnement :
- `catalog(db)` → liste publique (sans clé) ;
- `resolve(name, db)` → instance fournisseur ou local en fallback ;
- `complete(prompt, provider, db)` → texte + métadonnées de mesure.

## Routage et résilience (à implémenter en Phase 3)

1. Fournisseur explicite de la requête > fournisseur par défaut (`AI_PROVIDER`) > local.
2. Si le fournisseur demandé n'est pas configuré → local avec la raison `non configuré`.
3. En cas d'erreur HTTP → local avec le code et le message du fournisseur.
4. Mesure de **latence** autour de l'appel et **suivi des tokens** seulement si le fournisseur les renvoie (jamais de coût inventé).
5. Journalisation sans aucune clé, via le journal d'audit existant.
6. Un seul modèle local (Ollama) sollicité à la fois : le Resource Manager sérialise déjà les outils lourds.

## Ajouter un fournisseur (procédure, sans modifier les agents)

1. Ajouter une entrée dans `PROVIDER_CATALOG` (modèle, URL de base, attribut de clé, page de clé).
2. Ajouter les champs correspondants dans `Settings` (`.env`).
3. Si l'API n'est pas compatible OpenAI : créer une sous-classe de `BaseProvider` (comme `GeminiProvider`).
4. Ajouter un test avec couche HTTP simulée vérifiant l'URL, les en-têtes (clé jamais dans l'URL si possible) et le parsing.
5. Rien à changer dans les agents ni dans l'orchestrateur : ils dépendent d'un `kind`, pas d'un vendor.

## Limites assumées

- Quotas et tarifs sont gérés par les fournisseurs ; la plateforme ne les invente pas, elle affiche les erreurs réelles.
- Aucun appel réel avec clé n'est exécuté dans les tests (pas de réseau, pas de secret dans la CI).
