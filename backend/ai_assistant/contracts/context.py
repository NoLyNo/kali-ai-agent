"""Context contracts: every infrastructure fact carries its provenance."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from backend.ai_assistant.contracts.common import (
    Freshness,
    VerificationStatus,
    assert_no_secret_keys,
    new_id,
    utcnow,
)

FactCategory = Literal["inventory", "service", "configuration", "vulnerability", "incident", "metric", "conversation", "knowledge", "mission"]


class SubAgentContextFact(BaseModel):
    """One fact given to an agent: source, date, confidence and verification are mandatory.

    A stale or unverified fact must never be presented as a current observation.
    """

    fact_id: str = Field(default_factory=new_id)
    content: str = Field(min_length=1, max_length=4000)
    category: FactCategory
    source: str = Field(min_length=1, max_length=128)
    observed_at: datetime = Field(default_factory=utcnow)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    freshness: Freshness = Freshness.UNKNOWN
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    host_id: str | None = Field(default=None, max_length=64)
    evidence_ref: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def metadata_has_no_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        return assert_no_secret_keys(value, path="metadata")

    @field_validator("source")
    @classmethod
    def source_is_explicit(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("a fact must name its source")
        return value
