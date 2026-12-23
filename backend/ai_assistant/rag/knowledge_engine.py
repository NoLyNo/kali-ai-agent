"""Knowledge Engine: ingestion of uploaded documents + measured retrieval evaluation."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.rag.document_loader import load_from_bytes
from backend.ai_assistant.rag.retriever import hybrid_search
from backend.knowledge.rag import ingest_document
from backend.security.audit import record_audit


def ingest_uploaded_document(db: Session, filename: str, content: bytes, actor: str) -> dict[str, Any]:
    loaded = load_from_bytes(filename, content)
    result = ingest_document(
        db,
        title=loaded.title,
        content=loaded.content,
        source=loaded.source,
        doc_type=loaded.doc_type,
        version="1",
    )
    record_audit(db, actor, "knowledge.upload", result["document_id"], details={"title": loaded.title, "bytes": loaded.size, "type": loaded.doc_type})
    return {**result, "bytes": loaded.size, "doc_type": loaded.doc_type}


def evaluate_retrieval(db: Session, cases: list[dict[str, str]], top_k: int = 5, compare_modes: bool = False) -> dict[str, Any]:
    """Measure the real hit rate / MRR of the retrievers on the local corpus."""
    from backend.ai_assistant.rag.reranker import rerank
    from backend.knowledge.rag import search as lexical_search

    results = []
    for case in cases:
        hits = hybrid_search(db, case["query"], top_k=top_k)
        titles = [hit["title"] for hit in hits]
        rank = next((index + 1 for index, title in enumerate(titles) if title == case["expected_title"]), None)
        results.append({"query": case["query"], "expected_title": case["expected_title"], "rank": rank, "hit": rank is not None, "top_titles": titles[:3]})
    total = len(results)
    output = {
        "hit_rate_pct": round(100 * sum(1 for r in results if r["hit"]) / total, 1) if total else None,
        "mrr": round(sum(1 / r["rank"] for r in results if r["rank"]) / total, 3) if total else None,
        "top_k": top_k,
        "cases": results,
        "note": "Mesure réelle sur le corpus local (aucune valeur estimée).",
    }
    if compare_modes and cases:
        by_mode: dict[str, dict[str, Any]] = {}
        for mode in ("lexical", "hybrid", "hybrid_rerank"):
            hits_count = 0
            reciprocal_rank = 0.0
            for case in cases:
                if mode == "lexical":
                    hits = lexical_search(db, case["query"], top_k=top_k)
                elif mode == "hybrid":
                    hits = hybrid_search(db, case["query"], top_k=top_k)
                else:
                    hits = rerank(hybrid_search(db, case["query"], top_k=top_k), case["query"])
                rank = next((index + 1 for index, hit in enumerate(hits) if hit["title"] == case["expected_title"]), None)
                if rank:
                    hits_count += 1
                    reciprocal_rank += 1 / rank
            by_mode[mode] = {"hit_rate_pct": round(100 * hits_count / len(cases), 1), "mrr": round(reciprocal_rank / len(cases), 3)}
        output["by_mode"] = by_mode
        output["modes_note"] = "Comparaison mesurée sur le même jeu de cas : lexical vs hybride vs hybride + reranking."
    return output


def create_document_version(db: Session, document_id: str, content: str, actor: str = "system", fetched_at: Any = None) -> dict[str, Any]:
    """Create the next version of a document and supersede the previous one."""
    from backend.core.errors import Conflict, NotFound
    from backend.database.models import KnowledgeDocument
    from backend.security.audit import record_audit

    old = db.get(KnowledgeDocument, document_id)
    if old is None:
        raise NotFound("Document not found", {"document_id": document_id})
    if old.superseded_by:
        raise Conflict("Document already superseded", {"document_id": document_id, "superseded_by": old.superseded_by})
    next_version = str(int(old.version) + 1) if old.version.isdigit() else f"{old.version}.1"
    result = ingest_document(db, title=old.title, content=content, source=old.source, doc_type=old.doc_type, version=next_version)
    old.superseded_by = result["document_id"]
    db.commit()
    record_audit(db, actor, "knowledge.version", old.id, details={"new_document_id": result["document_id"], "version": next_version})
    return {"previous_document_id": old.id, "document_id": result["document_id"], "version": next_version, "chunks": result["chunks"], "title": old.title}


def document_freshness(db: Session, document_id: str) -> dict[str, Any]:
    from datetime import datetime, timezone

    from backend.core.errors import NotFound
    from backend.database.models import KnowledgeDocument

    doc = db.get(KnowledgeDocument, document_id)
    if doc is None:
        raise NotFound("Document not found", {"document_id": document_id})
    fetched = doc.fetched_at or doc.updated_at
    if fetched is not None and fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    age_days = (datetime.now(timezone.utc) - fetched).days if fetched else None
    freshness = "UNKNOWN" if age_days is None else ("CURRENT" if age_days <= 7 else "RECENT" if age_days <= 90 else "STALE")
    return {
        "document_id": doc.id,
        "title": doc.title,
        "version": doc.version,
        "checksum": doc.checksum,
        "fetched_at": fetched.isoformat() if fetched else None,
        "age_days": age_days,
        "freshness": freshness,
        "superseded_by": doc.superseded_by,
        "note": "Seuils : CURRENT ≤ 7 j, RECENT ≤ 90 j, STALE au-delà ; une donnée ancienne n'est jamais présentée comme actuelle.",
    }
