"""Authorization contracts: the decision is deterministic and explainable."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

AuthorizationCategory = Literal["A", "B", "C", "D"]


class AuthorizationRequest(BaseModel):
    operation: str = Field(min_length=2, max_length=64)
    tool_id: str | None = Field(default=None, max_length=64)
    target: str | None = Field(default=None, max_length=64)
    mission_id: str | None = Field(default=None, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, max_length=32)


class AuthorizationDecision(BaseModel):
    category: AuthorizationCategory
    allowed: bool
    reason: str
    requires_approval: bool = False
    requires_privilege: bool = False
    required_permission: str | None = None
    operation_fingerprint: str
    checks: list[dict[str, Any]] = Field(default_factory=list)
    note: str = "Authentification ≠ autorisation : la permission est évaluée indépendamment de la session."
