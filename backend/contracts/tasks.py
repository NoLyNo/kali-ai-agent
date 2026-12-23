"""Task and result contracts for missions."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AgentTask(BaseModel):
    task_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    mission_id: str = Field(min_length=2, max_length=64)
    agent_id: str = Field(min_length=2, max_length=64)
    task_type: str = Field(min_length=2, max_length=64)
    priority: int = Field(default=5, ge=0, le=9)
    scope: str = Field(default="", max_length=128)
    input: dict[str, Any] = Field(default_factory=dict)
    approval: Literal["not_required", "pending", "approved", "rejected"] = "not_required"
    timeout_seconds: int = Field(default=30, ge=1, le=3600)
    correlation_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    created_at: datetime = Field(default_factory=_now)
    # AI-1 additive fields (backward compatible, all optional):
    parent_task_id: str | None = None
    source_agent: str | None = None
    destination_agent: str | None = None
    required_capabilities: list[str] = Field(default_factory=list)
    permission_reference: str | None = None
    resource_estimate: dict[str, Any] = Field(default_factory=dict)


class AgentResult(BaseModel):
    task_id: str
    agent_id: str
    status: Literal["ok", "denied", "error", "timeout", "unavailable", "disabled", "throttled"]
    summary: str = ""
    findings: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    execution_time_ms: int = Field(default=0, ge=0)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    completed_at: datetime = Field(default_factory=_now)
    # AI-1 additive fields (backward compatible):
    evidence_references: list[str] = Field(default_factory=list)
    error_code: str | None = None

    @classmethod
    def from_legacy(cls, result: Any, agent_id: str, task_id: str = "", execution_time_ms: int = 0) -> "AgentResult":
        """Adapt the existing dataclass AgentResult (agents/base.py)."""
        status = getattr(result, "status", "error")
        mapped = status if status in {"ok", "denied", "error"} else "error"
        return cls(
            task_id=task_id,
            agent_id=agent_id,
            status=mapped,
            summary=str(getattr(result, "data", {}))[:500] if getattr(result, "data", None) else "",
            errors=[getattr(result, "error", "")] if getattr(result, "error", "") else [],
            execution_time_ms=execution_time_ms,
            confidence=0.8 if mapped == "ok" else 0.2,
        )
