"""Three-layer memory for the AI assistant (text only, 8 GB friendly).

- Conversation memory: bounded chat history per conversation.
- Operational memory: missions, agent runs, incidents, findings, backups, alerts.
- Knowledge memory: the existing local RAG (documents + chunks).
No embedding model is loaded in memory: retrieval stays lexical and bounded.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database.models import (
    Alert,
    AttackPath,
    ConfigBackup,
    ConversationMessage,
    Finding,
    Host,
    KnowledgeChunk,
    KnowledgeDocument,
    Mission,
    SecurityIncident,
)

MAX_HISTORY_MESSAGES = 6
MAX_HISTORY_CHARS = 2400


def conversation_history(db: Session, conversation_id: str, limit: int = MAX_HISTORY_MESSAGES) -> list[dict[str, str]]:
    rows = (
        db.query(ConversationMessage)
        .filter(ConversationMessage.conversation_id == conversation_id)
        .order_by(ConversationMessage.created_at.desc())
        .limit(limit)
        .all()
    )
    history = [{"role": r.role, "content": r.content} for r in reversed(rows)]
    total = 0
    bounded: list[dict[str, str]] = []
    for item in reversed(history):
        if total + len(item["content"]) > MAX_HISTORY_CHARS:
            break
        bounded.append(item)
        total += len(item["content"])
    return list(reversed(bounded))


def save_exchange(
    db: Session,
    *,
    conversation_id: str,
    user_id: str,
    question: str,
    answer: str,
    provider: str,
    model: str,
    sources: list[str],
) -> None:
    db.add(ConversationMessage(conversation_id=conversation_id, user_id=user_id, role="user", content=question[:4000]))
    db.add(
        ConversationMessage(
            conversation_id=conversation_id,
            user_id=user_id,
            role="assistant",
            content=answer[:8000],
            provider=provider,
            model=model,
            sources=sources[:20],
        )
    )
    db.commit()


def list_conversations(db: Session, limit: int = 30) -> list[dict[str, Any]]:
    rows = (
        db.query(
            ConversationMessage.conversation_id,
            func.count(ConversationMessage.id),
            func.max(ConversationMessage.created_at),
        )
        .group_by(ConversationMessage.conversation_id)
        .order_by(func.max(ConversationMessage.created_at).desc())
        .limit(limit)
        .all()
    )
    return [{"conversation_id": cid, "messages": count, "last_at": last} for cid, count, last in rows]


def conversation_messages(db: Session, conversation_id: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = (
        db.query(ConversationMessage)
        .filter(ConversationMessage.conversation_id == conversation_id)
        .order_by(ConversationMessage.created_at.asc())
        .limit(limit)
        .all()
    )
    return [
        {"id": r.id, "role": r.role, "content": r.content, "provider": r.provider, "model": r.model, "sources": r.sources, "created_at": r.created_at}
        for r in rows
    ]


def purge_conversations(db: Session, older_than_days: int, dry_run: bool = True) -> dict[str, Any]:
    """Retention policy: delete conversation messages older than N days.

    Dry-run by default. Returns the exact counts; the caller audits the real purge.
    """
    from datetime import datetime, timedelta, timezone

    if older_than_days < 1:
        raise ValueError("older_than_days must be >= 1")
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=older_than_days)
    query = db.query(ConversationMessage).filter(ConversationMessage.created_at < cutoff)
    count = query.count()
    deleted = 0
    if not dry_run:
        deleted = query.delete(synchronize_session=False)
        db.commit()
    return {"cutoff": cutoff.isoformat(), "older_than_days": older_than_days, "messages": count, "deleted": deleted, "dry_run": dry_run}


def operational_memory(db: Session) -> dict[str, Any]:
    """Real operational history exposed to the assistant (counts only, cheap)."""
    hosts = db.query(Host).all()
    return {
        "hosts": len(hosts),
        "devices_identified": sum(1 for h in hosts if h.identification_status == "identified"),
        "devices_unknown": sum(1 for h in hosts if h.identification_status != "identified"),
        "devices_managed": sum(1 for h in hosts if h.management_status in {"managed", "authenticated"}),
        "devices_without_management": sum(1 for h in hosts if h.management_status == "unmanaged"),
        "missions": db.query(Mission).count(),
        "missions_running": db.query(Mission).filter(Mission.status.in_(["RUNNING", "READY", "WAITING_APPROVAL"])).count(),
        "incidents_open": db.query(SecurityIncident).filter(SecurityIncident.status.in_(["new", "investigating", "contained"])).count(),
        "incidents_total": db.query(SecurityIncident).count(),
        "findings": db.query(Finding).count(),
        "findings_critical": db.query(Finding).filter(Finding.severity == "critical").count(),
        "attack_paths": db.query(AttackPath).count(),
        "alerts_open": db.query(Alert).filter(Alert.status == "open").count(),
        "backups_ok": db.query(ConfigBackup).filter(ConfigBackup.status == "ok").count(),
    }


def memory_overview(db: Session) -> dict[str, Any]:
    conversations = db.query(func.count(func.distinct(ConversationMessage.conversation_id))).scalar() or 0
    messages = db.query(ConversationMessage).count()
    documents = db.query(KnowledgeDocument).count()
    chunks = db.query(KnowledgeChunk).count()
    return {
        "conversation": {"conversations": conversations, "messages": messages, "bounded_history": {"max_messages": MAX_HISTORY_MESSAGES, "max_chars": MAX_HISTORY_CHARS}},
        "operational": operational_memory(db),
        "knowledge": {"documents": documents, "chunks": chunks},
        "note": "Mémoire en texte uniquement : aucun modèle d'embedding n'est chargé en permanence (contrainte 8 Go).",
    }
