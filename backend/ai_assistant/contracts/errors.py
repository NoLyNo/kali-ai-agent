"""Structured error contracts for AI components (no secret ever included)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

ERROR_CATEGORIES = ("validation", "authorization", "scope", "approval", "privilege", "provider", "resource", "not_found", "conflict", "internal")


class ContractIssue(BaseModel):
    code: str = Field(min_length=2, max_length=48)
    message: str = Field(min_length=1, max_length=500)
    field: str | None = Field(default=None, max_length=128)
    category: str = Field(default="validation", max_length=32)
    details: dict[str, Any] = Field(default_factory=dict)


class ContractErrorDetail(BaseModel):
    """Uniform error body: never includes credentials or raw provider payloads."""

    code: str = Field(min_length=2, max_length=48)
    message: str = Field(min_length=1, max_length=500)
    issues: list[ContractIssue] = Field(default_factory=list, max_length=20)

    @classmethod
    def from_issues(cls, code: str, message: str, issues: list[ContractIssue]) -> "ContractErrorDetail":
        return cls(code=code, message=message, issues=issues[:20])
