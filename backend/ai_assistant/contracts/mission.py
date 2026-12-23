"""Mission contracts: reuse the existing MissionPlan family, add the execution view."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from backend.ai_assistant.contracts.common import ExecutionPhase, utcnow
from backend.contracts.mission_plan import MissionPlan, MissionPlanStep, ResourceEstimate, TaskDependency

ApprovalStatus = Literal["not_required", "pending", "approved", "rejected"]


class MissionExecutionView(BaseModel):
    """Read model: keeps approval and execution states separate (never conflated)."""

    mission_id: str = Field(min_length=1, max_length=64)
    plan_id: str | None = Field(default=None, max_length=64)
    approval_status: ApprovalStatus = "not_required"
    execution_status: ExecutionPhase = ExecutionPhase.PLANNED
    authorization_reference: str | None = Field(default=None, max_length=64)
    updated_at: datetime = Field(default_factory=utcnow)


__all__ = [
    "MissionPlan",
    "MissionPlanStep",
    "ResourceEstimate",
    "TaskDependency",
    "MissionExecutionView",
    "ApprovalStatus",
]
