"""Intent V2 contract (the full engine is implemented in Phase AI-2).

The classification never authorizes an operation: it is a hint consumed by the
assistant pipeline, while authorization stays in the deterministic engine.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from backend.contracts.assistant import AssistantIntent

DetectionMethod = Literal["rules", "aliases", "llm", "fallback"]


class IntentDecisionV2(BaseModel):
    primary_intent: AssistantIntent
    secondary_intents: list[AssistantIntent] = Field(default_factory=list, max_length=5)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    ambiguity: bool = False
    clarification_required: bool = False
    clarification_question: str | None = Field(default=None, max_length=500)
    matched_aliases: list[str] = Field(default_factory=list, max_length=20)
    detection_method: DetectionMethod = "rules"

    @property
    def authorizes_operation(self) -> bool:
        """An intent is never an authorization (kept explicit in the contract)."""
        return False
