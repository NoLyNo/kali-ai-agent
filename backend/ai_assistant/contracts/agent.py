"""Inter-agent communication V2: standardized, data-only envelopes.

An envelope carries structured data and references - never an executable command.
The existing AgentTask/AgentResult/AgentMessage/BaseAgentContract are re-exported
unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from backend.ai_assistant.contracts.common import assert_no_command_keys, assert_no_secret_keys, new_id, utcnow
from backend.contracts.agents import AgentCapability, BaseAgentContract
from backend.contracts.messages import AgentEvent, AgentMessage
from backend.contracts.tasks import AgentResult, AgentTask

EnvelopeStatus = Literal["ok", "denied", "error", "timeout", "unavailable", "waiting_approval"]


class AgentError(BaseModel):
    code: str = Field(min_length=2, max_length=48)
    message: str = Field(min_length=1, max_length=500)
    details: dict[str, Any] = Field(default_factory=dict)


class AgentEnvelope(BaseModel):
    """Standardized inter-agent message (no executable payload possible)."""

    message_id: str = Field(default_factory=new_id)
    correlation_id: str = Field(min_length=1, max_length=64)
    parent_task_id: str | None = Field(default=None, max_length=64)
    mission_id: str = Field(min_length=1, max_length=64)
    task_id: str = Field(min_length=1, max_length=64)
    source_agent: str = Field(min_length=2, max_length=64)
    destination_agent: str = Field(min_length=2, max_length=64)
    objective: str = Field(min_length=1, max_length=500)
    input_context: dict[str, Any] = Field(default_factory=dict)
    required_capabilities: list[str] = Field(default_factory=list, max_length=20)
    permission_reference: str | None = Field(default=None, max_length=64)
    resource_estimate: dict[str, Any] = Field(default_factory=dict)
    result_status: EnvelopeStatus = "ok"
    evidence_references: list[str] = Field(default_factory=list, max_length=50)
    errors: list[AgentError] = Field(default_factory=list, max_length=10)
    created_at: datetime = Field(default_factory=utcnow)

    @field_validator("input_context", "resource_estimate")
    @classmethod
    def payloads_are_data_only(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_no_secret_keys(value)
        return assert_no_command_keys(value)


__all__ = [
    "AgentTask",
    "AgentResult",
    "AgentMessage",
    "AgentEvent",
    "AgentCapability",
    "BaseAgentContract",
    "AgentEnvelope",
    "AgentError",
    "EnvelopeStatus",
]
