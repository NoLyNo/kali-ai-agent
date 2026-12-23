"""Reasoning contracts: structured, auditable summaries - never private chain-of-thought.

Every field is a concise, checkable statement. There is deliberately no free-form
"thought" field: observed facts, hypotheses, inferences and recommendations are
separated so a reader can verify each one.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from backend.ai_assistant.contracts.common import EvidenceNature, new_id, utcnow


class ObservedFact(BaseModel):
    statement: str = Field(min_length=1, max_length=1000)
    evidence_reference: str | None = Field(default=None, max_length=256)
    nature: EvidenceNature = EvidenceNature.OBSERVED


class Hypothesis(BaseModel):
    statement: str = Field(min_length=1, max_length=1000)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    supporting_evidence: list[str] = Field(default_factory=list, max_length=20)


class Inference(BaseModel):
    statement: str = Field(min_length=1, max_length=1000)
    basis: str = Field(default="", max_length=500)


class RecommendationItem(BaseModel):
    action: str = Field(min_length=1, max_length=1000)
    priority: Literal["P1", "P2", "P3", "P4", "P5"] = "P3"
    requires_approval: bool = True


class ReasoningTrace(BaseModel):
    reasoning_id: str = Field(default_factory=new_id)
    objective: str = Field(min_length=1, max_length=1000)
    observed_facts: list[ObservedFact] = Field(default_factory=list, max_length=50)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=20)
    inferences: list[Inference] = Field(default_factory=list, max_length=20)
    contradictions: list[str] = Field(default_factory=list, max_length=20)
    missing_information: list[str] = Field(default_factory=list, max_length=20)
    recommendations: list[RecommendationItem] = Field(default_factory=list, max_length=20)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence_references: list[str] = Field(default_factory=list, max_length=50)
    verification: dict = Field(default_factory=dict, description="Affirmations vérifiées et non vérifiables (pas d'action exécutée)")
    created_at: datetime = Field(default_factory=utcnow)

    @property
    def recommendation_is_not_an_action(self) -> bool:
        return True
