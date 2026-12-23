"""Memory contracts: four layers, provenance, expiry - never secrets."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from backend.ai_assistant.contracts.common import assert_no_secret_keys, new_id, utcnow

MemoryLayer = Literal["conversation", "preference", "infrastructure", "security_knowledge"]


class MemoryRecord(BaseModel):
    memory_id: str = Field(default_factory=new_id)
    layer: MemoryLayer
    content: str = Field(min_length=1, max_length=8000)
    source: str = Field(min_length=1, max_length=128)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    verified: bool = False
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    expires_at: datetime | None = None
    evidence_reference: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def metadata_has_no_secrets(cls, value: dict[str, Any]) -> dict[str, Any]:
        return assert_no_secret_keys(value)

    @model_validator(mode="after")
    def expiry_is_after_creation(self) -> "MemoryRecord":
        if self.expires_at is not None and self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self

    @property
    def expired(self) -> bool:
        return self.expires_at is not None and self.expires_at <= utcnow()
