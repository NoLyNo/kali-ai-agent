"""Mission plan contracts: plan, steps, estimate, dry-run result.

A plan is data. A dry run only validates it - it never launches a tool, and its
state `SIMULATED` is always distinct from `EXECUTED`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class TaskDependency(BaseModel):
    task_id: str
    depends_on: list[str] = Field(default_factory=list)


class ResourceEstimate(BaseModel):
    ram_mb: int = 0
    duration_seconds: int | None = None
    concurrency: int = 1
    heavy_tools: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class MissionPlanStep(BaseModel):
    step_id: str
    description: str
    agent_id: str
    action: str = ""
    tool_id: str | None = None
    validated_arguments: dict[str, Any] = Field(default_factory=dict)
    prerequisites: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    risk_level: str = "low"
    timeout_seconds: int = 30
    expected_output: str = ""
    success_criteria: list[str] = Field(default_factory=list)
    failure_handling: str = ""
    depends_on: list[str] = Field(default_factory=list)
    # AI-1 additive fields (backward compatible, all optional):
    required_tools: list[str] = Field(default_factory=list)
    estimated_resources: dict[str, Any] = Field(default_factory=dict)
    authorization_reference: str | None = None
    approval_status: str = "not_required"  # not_required | pending | approved | rejected
    execution_status: str = "PLANNED"  # PLANNED | SIMULATED | APPROVED | EXECUTED | VERIFIED | FAILED | CANCELLED


class MissionPlan(BaseModel):
    mission_id: str
    objective: str
    mission_type: str
    scope: str | None = None
    target_assets: list[str] = Field(default_factory=list)
    selected_agents: list[str] = Field(default_factory=list)
    selected_tools: list[str] = Field(default_factory=list)
    execution_steps: list[MissionPlanStep] = Field(default_factory=list)
    dependencies: dict[str, list[str]] = Field(default_factory=dict)
    resource_estimate: ResourceEstimate = Field(default_factory=ResourceEstimate)
    risk_assessment: dict[str, Any] = Field(default_factory=dict)
    required_permissions: list[str] = Field(default_factory=list)
    approval_requirements: list[str] = Field(default_factory=list)
    validation_criteria: list[str] = Field(default_factory=list)
    rollback_strategy: str = ""
    status: str = "draft"  # draft | validated | SIMULATED | approved | rejected | executed
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
