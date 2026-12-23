"""Conversation Manager: lifecycle of assistant conversations.

Thin layer over the existing knowledge/memory module - no duplication of the
storage logic, plus controlled deletion and audit.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Forbidden
from backend.database.models import ConversationMessage, User
from backend.knowledge.memory import (
    conversation_history,
    conversation_messages,
    list_conversations,
    save_exchange,
)
from backend.security.audit import record_audit

MAX_MESSAGE_CHARS = 4000


class ConversationManager:
    def open(self, db: Session, conversation_id: str | None = None) -> str:
        """Return an existing conversation id or a new one (no write until first exchange)."""
        return conversation_id or uuid.uuid4().hex

    def can_access(self, db: Session, conversation_id: str, user: User) -> bool:
        """Owner-based access; administrators may access everything."""
        if user.role == "admin":
            return True
        owners = {
            row[0]
            for row in db.query(ConversationMessage.user_id).filter(ConversationMessage.conversation_id == conversation_id).distinct().all()
        }
        return not owners or owners == {user.username}

    def _assert_access(self, db: Session, conversation_id: str, user: User) -> None:
        if not self.can_access(db, conversation_id, user):
            raise Forbidden("Conversation non accessible", {"conversation_id": conversation_id})

    def history(self, db: Session, conversation_id: str, user: User) -> list[dict[str, str]]:
        self._assert_access(db, conversation_id, user)
        return conversation_history(db, conversation_id)

    def record_exchange(
        self,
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
        save_exchange(
            db,
            conversation_id=conversation_id,
            user_id=user_id,
            question=question[:MAX_MESSAGE_CHARS],
            answer=answer,
            provider=provider,
            model=model,
            sources=sources,
        )

    def transcript(self, db: Session, conversation_id: str, user: User, limit: int = 100) -> list[dict[str, Any]]:
        self._assert_access(db, conversation_id, user)
        return conversation_messages(db, conversation_id, limit=limit)

    def list(self, db: Session, user: User, limit: int = 30) -> list[dict[str, Any]]:
        data = list_conversations(db, limit * 5 if user.role != "admin" else limit)
        if user.role == "admin":
            return data[:limit]
        return [item for item in data if self.can_access(db, item["conversation_id"], user)][:limit]

    def delete(self, db: Session, conversation_id: str, user: User) -> dict[str, Any]:
        self._assert_access(db, conversation_id, user)
        deleted = (
            db.query(ConversationMessage)
            .filter(ConversationMessage.conversation_id == conversation_id)
            .delete(synchronize_session=False)
        )
        db.commit()
        if deleted:
            record_audit(db, user.username, "assistant.conversation_delete", conversation_id, details={"messages": deleted})
        return {"conversation_id": conversation_id, "deleted_messages": deleted}


conversation_manager = ConversationManager()
