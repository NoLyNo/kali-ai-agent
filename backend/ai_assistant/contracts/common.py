"""Shared enums and helpers for AI contracts (no business logic)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class ExecutionPhase(str, Enum):
    """Lifecycle of anything the platform does - never conflate these states."""

    PLANNED = "PLANNED"
    SIMULATED = "SIMULATED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class EvidenceNature(str, Enum):
    """A generated AI text is never an observation of the infrastructure."""

    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"
    VERIFIED = "VERIFIED"
    GENERATED = "GENERATED"


class Freshness(str, Enum):
    CURRENT = "CURRENT"
    RECENT = "RECENT"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    INFERRED = "INFERRED"


class PrivacyClass(str, Enum):
    LOCAL_ONLY = "local_only"
    EXTERNAL_ALLOWED = "external_allowed"
    UNKNOWN = "unknown"


# Contracts never carry credentials: these keys are rejected in free-form metadata.
FORBIDDEN_SECRET_KEYS = frozenset(
    {"password", "passwd", "api_key", "apikey", "token", "secret", "private_key", "auth_password", "priv_password", "community", "bearer"}
)


def assert_no_secret_keys(payload: dict[str, Any], path: str = "payload") -> dict[str, Any]:
    """Reject credential-like keys in metadata (validation only, no storage)."""
    if not isinstance(payload, dict):
        return payload
    for key, value in payload.items():
        if str(key).lower() in FORBIDDEN_SECRET_KEYS:
            raise ValueError(f"Forbidden secret-like key '{key}' at {path}: AI contracts never carry credentials")
        if isinstance(value, dict):
            assert_no_secret_keys(value, f"{path}.{key}")
    return payload


# Agents transmit structured DATA only - never an executable command.
FORBIDDEN_COMMAND_KEYS = frozenset({"command", "cmd", "argv", "shell", "exec", "script", "powershell", "bash"})


def assert_no_command_keys(payload: dict[str, Any], path: str = "payload") -> dict[str, Any]:
    if not isinstance(payload, dict):
        return payload
    for key, value in payload.items():
        if str(key).lower() in FORBIDDEN_COMMAND_KEYS:
            raise ValueError(f"Forbidden key '{key}' at {path}: agents may never transmit executable commands")
        if isinstance(value, dict):
            assert_no_command_keys(value, f"{path}.{key}")
    return payload
