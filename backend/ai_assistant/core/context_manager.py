"""Context Manager: bounded, dated context for one assistant request.

Only what is useful for the request is assembled: recent conversation, the
mission in progress (if any), live infrastructure counters, relevant RAG
extracts (with provenance) and staleness warnings. No unbounded dump of the DB.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.core.conversation_manager import conversation_manager
from backend.ai_assistant.core.intent_engine import IntentDecision
from backend.contracts.assistant import AssistantIntent, AssistantRequest
from backend.database.models import Mission
from backend.knowledge.memory import operational_memory
from backend.knowledge.rag import search


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


KNOWLEDGE_INTENTS = {
    AssistantIntent.KNOWLEDGE_QUERY,
    AssistantIntent.SECURITY_AUDIT,
    AssistantIntent.VULNERABILITY_ANALYSIS,
    AssistantIntent.CONFIGURATION_AUDIT,
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT,
    AssistantIntent.FIREWALL_ANALYSIS,
}


@dataclass
class AssistantContext:
    history: list[dict[str, str]] = field(default_factory=list)
    mission: dict[str, Any] | None = None
    infrastructure: dict[str, Any] = field(default_factory=dict)
    knowledge: list[dict[str, Any]] = field(default_factory=list)
    preferences: dict[str, Any] = field(default_factory=dict)  # Phase 7 (preference memory)
    stale_warnings: list[str] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    facts_summary: dict[str, Any] = field(default_factory=dict)

    def sources(self) -> list[str]:
        return [f"{k['title']} (source: {k['source']}, v{k['version']}, score={k['score']})" for k in self.knowledge]

    def to_dict(self) -> dict[str, Any]:
        return {
            "history_messages": len(self.history),
            "mission": self.mission,
            "infrastructure": self.infrastructure,
            "knowledge_extracts": [{"title": k["title"], "source": k["source"], "score": k["score"]} for k in self.knowledge],
            "preferences": self.preferences,
            "stale_warnings": self.stale_warnings,
            "facts_summary": self.facts_summary,
        }


class ContextManager:
    MAX_KNOWLEDGE_EXTRACTS = 5
    MAX_KNOWLEDGE_CHARS = 3000

    def build(self, db: Session, request: AssistantRequest, decision: IntentDecision, user: Any = None, profile: Any = None) -> AssistantContext:
        from backend.ai_assistant.modes import get_profile

        profile = profile or get_profile(request.mode)
        # Conversation history is owner-checked (403 for another user's conversation).
        history = conversation_manager.history(db, request.conversation_id, user) if request.conversation_id and user is not None else []

        mission_summary = None
        if request.mission_context:
            mission = db.get(Mission, request.mission_context)
            if mission is not None:
                mission_summary = {
                    "id": mission.id,
                    "status": mission.status,
                    "engine": mission.engine,
                    "objective": mission.objective[:200],
                }

        infrastructure = operational_memory(db)

        knowledge: list[dict[str, Any]] = []
        if decision.intent in KNOWLEDGE_INTENTS or "?" in request.message:
            budget = profile.max_knowledge_chars
            for item in search(db, request.message, top_k=profile.max_knowledge_extracts):
                text = item["text"][: min(800, budget)]
                if not text:
                    break
                budget -= len(text)
                knowledge.append({"title": item["title"], "source": item["source"], "version": item["version"], "score": item["score"], "text": text})
                if budget <= 0:
                    break

        stale: list[str] = []
        from backend.database.models import Host

        latest_host = db.query(Host).order_by(Host.last_seen.desc()).first()
        last_seen = _utc(latest_host.last_seen) if latest_host is not None else None
        if last_seen is not None:
            age_hours = (datetime.now(timezone.utc) - last_seen).total_seconds() / 3600
            if age_hours > 24:
                stale.append(
                    f"Inventaire non rafraîchi depuis {int(age_hours // 24)} jour(s) (dernière collecte {last_seen.isoformat()}) : ne pas présenter ces données comme l'état actuel."
                )

        from backend.ai_assistant.intelligence.context_facts import build_context_facts, facts_to_summary

        facts = build_context_facts(db, request.mission_context)
        for fact in facts:
            if fact.freshness.value == "STALE":
                stale.append(f"Fait ancien ({fact.source}) : {fact.content[:120]}")

        return AssistantContext(
            history=history,
            mission=mission_summary,
            infrastructure=infrastructure,
            knowledge=knowledge,
            stale_warnings=stale,
            facts=[f.model_dump(mode="json") for f in facts],
            facts_summary=facts_to_summary(facts),
        )


context_manager = ContextManager()
