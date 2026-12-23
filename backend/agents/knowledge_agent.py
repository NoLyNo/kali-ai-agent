"""7. Knowledge Agent (RAG ingestion and retrieval)."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.knowledge.rag import ingest_document, search


class KnowledgeAgent(BaseAgent):
    name = "KnowledgeAgent"
    actions = ("ingest", "search")
    required_permission = "read"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        if message.action == "ingest":
            return ingest_document(
                db,
                title=str(payload.get("title", "")),
                content=str(payload.get("content", "")),
                source=str(payload.get("source", "manual")),
                doc_type=str(payload.get("doc_type", "documentation")),
                version=str(payload.get("version", "1")),
            )
        return {"results": search(db, str(payload.get("query", "")), int(payload.get("top_k", 5)))}
