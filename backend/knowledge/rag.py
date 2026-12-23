"""Local lightweight RAG: deterministic lexical hashed bag-of-words + cosine search.

No external embedding service is required on 8 GB hosts. Embeddings are reproducible
hashed term-frequency vectors (documented as lexical, not semantic neural embeddings).
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import KnowledgeChunk, KnowledgeDocument

VECTOR_DIM = 192
TOKEN_RE = re.compile(r"[a-z0-9_àâäéèêëïîôùûüç\-]{2,}")


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def embed(text: str, dim: int = VECTOR_DIM) -> list[float]:
    vec = [0.0] * dim
    for token in tokenize(text):
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        vec[idx] += 1.0
    norm = math.sqrt(sum(v * v for v in vec))
    if norm:
        vec = [v / norm for v in vec]
    return vec


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


def chunk_text(text: str, chunk_size: int = 900, overlap: int = 120) -> list[str]:
    words = text.split()
    if not words:
        return []
    chunks: list[str] = []
    step = max(1, chunk_size - overlap)
    for start in range(0, len(words), step):
        piece = " ".join(words[start : start + chunk_size])
        if piece:
            chunks.append(piece)
        if start + chunk_size >= len(words):
            break
    return chunks


def ingest_document(
    db: Session,
    title: str,
    content: str,
    source: str = "manual",
    doc_type: str = "documentation",
    version: str = "1",
) -> dict[str, Any]:
    doc = KnowledgeDocument(
        title=title,
        content=content,
        source=source,
        doc_type=doc_type,
        version=version,
        checksum=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        fetched_at=datetime.now(timezone.utc),
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    chunks = chunk_text(content)
    for idx, text in enumerate(chunks):
        db.add(KnowledgeChunk(document_id=doc.id, position=idx, text=text, embedding=embed(text)))
    db.commit()
    return {"document_id": doc.id, "title": title, "chunks": len(chunks), "version": version}


def search(db: Session, query: str, top_k: int = 5) -> list[dict[str, Any]]:
    q_vec = embed(query)
    rows = (
        db.query(KnowledgeChunk, KnowledgeDocument)
        .join(KnowledgeDocument, KnowledgeChunk.document_id == KnowledgeDocument.id)
        # Superseded document versions are never returned.
        .filter(KnowledgeDocument.superseded_by.is_(None))
        .all()
    )
    scored = []
    for chunk, doc in rows:
        score = cosine_similarity(q_vec, chunk.embedding or [])
        if score > 0.01:
            scored.append(
                {
                    "chunk_id": chunk.id,
                    "document_id": doc.id,
                    "title": doc.title,
                    "source": doc.source,
                    "version": doc.version,
                    "doc_type": doc.doc_type,
                    "position": chunk.position,
                    "text": chunk.text,
                    "score": round(score, 4),
                }
            )
    scored.sort(key=lambda x: x["score"], reverse=True)
    return scored[:top_k]


def citations(results: list[dict[str, Any]]) -> list[str]:
    return [f"{r['title']} (source: {r['source']}, v{r['version']}, score={r['score']})" for r in results]
