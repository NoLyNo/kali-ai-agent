"""Hybrid retrieval: hashed lexical embeddings (existing) + BM25 over the same chunks.

Both scores are computed locally on the persisted chunks - no model is loaded.
Weights are explicit so the result is explainable (lexical_score, bm25_score).
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import KnowledgeChunk, KnowledgeDocument
from backend.knowledge.rag import cosine_similarity, embed, tokenize

DEFAULT_ALPHA = 0.5  # weight of the embedding score; (1 - alpha) for BM25


def bm25_scores(query_tokens: list[str], documents_tokens: list[list[str]], k1: float = 1.5, b: float = 0.75) -> list[float]:
    if not documents_tokens:
        return []
    total_docs = len(documents_tokens)
    avg_len = sum(len(doc) for doc in documents_tokens) / total_docs or 1.0
    document_freq: Counter[str] = Counter()
    for doc in documents_tokens:
        for term in set(doc):
            document_freq[term] += 1
    scores: list[float] = []
    for doc in documents_tokens:
        term_freq = Counter(doc)
        doc_len = len(doc) or 1
        score = 0.0
        for term in query_tokens:
            if term not in term_freq:
                continue
            df = document_freq[term]
            idf = math.log(1 + (total_docs - df + 0.5) / (df + 0.5))
            tf = term_freq[term]
            score += idf * (tf * (k1 + 1)) / (tf + k1 * (1 - b + b * doc_len / avg_len))
        scores.append(score)
    return scores


def hybrid_search(db: Session, query: str, top_k: int = 5, alpha: float = DEFAULT_ALPHA) -> list[dict[str, Any]]:
    rows = (
        db.query(KnowledgeChunk, KnowledgeDocument)
        .join(KnowledgeDocument, KnowledgeChunk.document_id == KnowledgeDocument.id)
        # Superseded versions are excluded, like in the lexical retriever.
        .filter(KnowledgeDocument.superseded_by.is_(None))
        .all()
    )
    if not rows:
        return []
    query_vector = embed(query)
    query_tokens = tokenize(query)
    bm25 = bm25_scores(query_tokens, [tokenize(chunk.text) for chunk, _ in rows])
    max_bm25 = max(bm25) if bm25 and max(bm25) > 0 else 1.0

    scored: list[dict[str, Any]] = []
    for (chunk, document), bm25_value in zip(rows, bm25):
        lexical = cosine_similarity(query_vector, chunk.embedding or [])
        normalized_bm25 = bm25_value / max_bm25 if max_bm25 else 0.0
        score = alpha * lexical + (1 - alpha) * normalized_bm25
        if score <= 0.01:
            continue
        scored.append(
            {
                "chunk_id": chunk.id,
                "document_id": document.id,
                "title": document.title,
                "source": document.source,
                "version": document.version,
                "doc_type": document.doc_type,
                "position": chunk.position,
                "text": chunk.text,
                "score": round(score, 4),
                "lexical_score": round(lexical, 4),
                "bm25_score": round(bm25_value, 4),
                "mode": "hybrid",
            }
        )
    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored[:top_k]
