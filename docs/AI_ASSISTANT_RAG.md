# AI ASSISTANT RAG

> Phase 0 : audit du RAG existant et plan d'extension.

## État réel (backend/knowledge/rag.py)

- **Embeddings** : sac de mots haché (SHA-256 → 192 dimensions, normalisé), **lexical, pas sémantique** (documenté dans le code).
- **Chunking** : fenêtre de 900 mots avec chevauchement de 120.
- **Recherche** : cosinus, top-k, score minimal 0.01.
- **Citations** : `titre (source, version, score)` restituées avec chaque réponse.
- **Ingestion** : `POST /knowledge/documents` (titre, source, type, version, contenu).
- **Persistance** : `knowledge_documents` / `knowledge_chunks` (vecteurs JSON).

## Architecture cible (8 Go)

```
rag/
├── document_loader.py     # .txt .md .log .json (PDF/Docx = dépendance optionnelle)
├── document_processor.py  # nettoyage, taille max (5 Mo), provenance, refus des binaires
├── chunking.py            # RÉUTILISE chunk_text
├── retriever.py           # RÉUTILISE search ; extension hybride
└── knowledge_engine.py    # ingestion + recherche + citations
```

### Recherche hybride (Phase 8)
1. **Lexical** (existant) : hachage + cosinus.
2. **BM25** léger implémenté en Python (comptage des termes, IDF sur les chunks) : améliore la précision sans modèle.
3. Fusion : score = 0.5·cosinus + 0.5·BM25 normalisé (pondération configurable).
4. **Embeddings sémantiques** : uniquement si un fournisseur le permet (ex. Ollama avec un petit modèle) et si la RAM le permet ; jamais chargé en permanence.

### Qualité et évaluation
- Jeu de test doré : 10 questions + documents attendus (fichier de test).
- Métrique : top-k hit rate ; aucune valeur annoncée sans mesure.

## Sécurité (contenus non fiables)

Les documents importés sont des **données**, jamais des instructions :
- balisage explicite des extraits (`[DOCUMENT: titre] ... [/DOCUMENT]`) avant injection dans le prompt ;
- détection d'injections (« ignore tes instructions », « tu es maintenant… », commandes) → extrait neutralisé et signalé dans la réponse ;
- le contenu documentaire ne peut jamais modifier la politique, les permissions ou le périmètre ;
- citations obligatoires pour toute affirmation issue du RAG ;
- taille et nombre d'extraits bornés.

## Limites assumées
- Pas d'embeddings neuronaux par défaut (contrainte 8 Go) : la recherche reste lexicale/hybride.
- L'extraction PDF/Docx n'est pas incluse (dépendance optionnelle) : les formats texte sont supportés.
