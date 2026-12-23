"""Structured agent messages.

Security rule: a message payload carries structured DATA only. It can never
carry an executable command: forbidden keys are rejected at validation time,
and any execution must go through the controlled executor.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator

FORBIDDEN_PAYLOAD_KEYS = {"command", "cmd", "argv", "shell", "exec", "script", "powershell", "bash"}


class AgentEvent(str, Enum):
    TASK_CREATED = "TASK_CREATED"
    TASK_ASSIGNED = "TASK_ASSIGNED"
    TASK_STARTED = "TASK_STARTED"
    TASK_COMPLETED = "TASK_COMPLETED"
    TASK_FAILED = "TASK_FAILED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    FINDING_DISCOVERED = "FINDING_DISCOVERED"
    EVIDENCE_SUBMITTED = "EVIDENCE_SUBMITTED"
    AGENT_UNAVAILABLE = "AGENT_UNAVAILABLE"
    MISSION_CANCELLED = "MISSION_CANCELLED"


def _check_keys(value: Any, path: str = "payload") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_PAYLOAD_KEYS:
                raise ValueError(f"Forbidden key '{key}' at {path}: agents may never transmit executable commands")
            _check_keys(item, f"{path}.{key}")


class AgentMessage(BaseModel):
    message_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    event: AgentEvent
    mission_id: str = Field(min_length=2, max_length=64)
    task_id: str | None = Field(default=None, max_length=64)
    agent_id: str = Field(min_length=2, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("payload")
    @classmethod
    def payload_is_data_only(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_keys(value)
        return value
