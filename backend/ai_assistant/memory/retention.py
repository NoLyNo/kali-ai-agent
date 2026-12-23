"""Memory hygiene: freshness reporting, retention purge and controlled corrections.

Rules enforced here:
- every memory keeps a timestamp and the purge is audited;
- stale knowledge is REPORTED, never silently deleted;
- corrections are explicit and audited (old/new hashes, never the content);
- no secret is ever stored in memory.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.errors import NotFound
from backend.database.models import ConversationMessage, KnowledgeDocument
from backend.knowledge.memory import purge_conversations
from backend.security.audit import record_audit

STALE_KNOWLEDGE_DAYS = 90


def _utc_naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return aware.replace(tzinfo=None)


def freshness_report(db: Session) -> dict:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    oldest = db.query(ConversationMessage).order_by(ConversationMessage.created_at.asc()).first()
    oldest_at = _utc_naive(oldest.created_at) if oldest else None
    documents = db.query(KnowledgeDocument).all()
    stale_documents = [
        document.title
        for document in documents
        if _utc_naive(document.updated_at) is not None and (now - _utc_naive(document.updated_at)).days > STALE_KNOWLEDGE_DAYS
    ]
    return {
        "conversation_messages": db.query(ConversationMessage).count(),
        "oldest_message_at": oldest_at.isoformat() if oldest_at else None,
        "oldest_age_days": (now - oldest_at).days if oldest_at else None,
        "retention_days": get_settings().conversation_retention_days,
        "knowledge_documents": len(documents),
        "stale_documents_count": len(stale_documents),
        "stale_documents": stale_documents[:10],
        "stale_threshold_days": STALE_KNOWLEDGE_DAYS,
        "note": "Les documents de connaissance périmés sont signalés, jamais supprimés silencieusement.",
    }


def memory_hygiene(db: Session, older_than_days: int | None, dry_run: bool, actor: str) -> dict:
    days = older_than_days or get_settings().conversation_retention_days
    purge = purge_conversations(db, days, dry_run=dry_run)
    report = freshness_report(db)
    if not dry_run and purge["deleted"]:
        record_audit(db, actor, "memory.hygiene", details={"deleted": purge["deleted"], "older_than_days": days})
    return {
        "purge": purge,
        "freshness": report,
        "dry_run": dry_run,
        "note": "Seule la purge de conversation supprime des données (auditée) ; les documents périmés restent signalés.",
    }


def correct_conversation_message(db: Session, conversation_id: str, message_id: str, corrected_content: str, actor: str) -> dict:
    row = (
        db.query(ConversationMessage)
        .filter(ConversationMessage.id == message_id, ConversationMessage.conversation_id == conversation_id)
        .first()
    )
    if row is None:
        raise NotFound("Conversation message not found", {"message_id": message_id, "conversation_id": conversation_id})
    old_hash = hashlib.sha256((row.content or "").encode("utf-8")).hexdigest()[:16]
    row.content = corrected_content[:8000]
    db.commit()
    new_hash = hashlib.sha256(row.content.encode("utf-8")).hexdigest()[:16]
    record_audit(db, actor, "memory.correction", message_id, details={"conversation_id": conversation_id, "old_hash": old_hash, "new_hash": new_hash})
    return {"message_id": message_id, "conversation_id": conversation_id, "corrected": True, "old_hash": old_hash, "new_hash": new_hash}
