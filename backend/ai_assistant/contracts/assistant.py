"""Assistant V2 contracts complementing backend/contracts/assistant.py (no duplicate)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from backend.ai_assistant.contracts.common import EvidenceNature, new_id, utcnow
from backend.ai_assistant.contracts.context import SubAgentContextFact
from backend.ai_assistant.contracts.rag import RagDocument
from backend.contracts.assistant import AssistantIntent, AssistantMode, AssistantRequest, AssistantResponse


class AssistantMessage(BaseModel):
    message_id: str = Field(default_factory=new_id)
    role: Literal["user", "assistant", "system"]
    content: str = Field(min_length=1, max_length=4000)
    created_at: datetime = Field(default_factory=utcnow)


class AssistantSource(BaseModel):
    kind: Literal["database", "rag", "tool", "mission", "agent", "provider"]
    reference: str = Field(min_length=1, max_length=256)
    title: str = Field(default="", max_length=256)
    nature: EvidenceNature = EvidenceNature.OBSERVED
    observed_at: datetime | None = None


class AssistantWarning(BaseModel):
    code: str = Field(min_length=2, max_length=48)
    message: str = Field(min_length=2, max_length=500)
    severity: Literal["info", "low", "medium", "high"] = "info"


class AssistantContext(BaseModel):
    conversation_id: str = Field(min_length=1, max_length=64)
    mission_id: str | None = Field(default=None, max_length=64)
    mode: AssistantMode = AssistantMode.GENERAL
    facts: list[SubAgentContextFact] = Field(default_factory=list, max_length=100)
    documents: list[RagDocument] = Field(default_factory=list, max_length=20)
    warnings: list[AssistantWarning] = Field(default_factory=list, max_length=20)
    generated_at: datetime = Field(default_factory=utcnow)


class AssistantDecision(BaseModel):
    """Proposed action - never an authorization nor an execution."""

    action: Literal["answer", "create_mission", "propose_configuration", "clarify", "refuse"]
    rationale: str = Field(default="", max_length=1000)
    intent: AssistantIntent | None = None
    requires_approval: bool = False
    authorization_reference: str | None = Field(default=None, max_length=64)


__all__ = [
    "AssistantRequest",
    "AssistantResponse",
    "AssistantMessage",
    "AssistantSource",
    "AssistantWarning",
    "AssistantContext",
    "AssistantDecision",
]
