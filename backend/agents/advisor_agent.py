"""8. AI Security Advisor (RAG-grounded, provider agnostic)."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.knowledge.providers import ask


class AISecurityAdvisor(BaseAgent):
    name = "AISecurityAdvisor"
    actions = ("advise", "chat")
    required_permission = "read"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        answer = ask(
            db,
            question=str(payload.get("message", "")),
            use_rag=bool(payload.get("use_rag", True)),
            provider_name=payload.get("provider"),
        )
        return {
            "answer": answer.answer,
            "provider": answer.provider,
            "model": answer.model,
            "sources": answer.sources,
            "grounded": answer.grounded,
        }
