"""Mission lifecycle state machine with validated transitions.

Every transition must be validated and is meant to be recorded (audit log)
by the caller in later phases.
"""

from __future__ import annotations

from enum import Enum

from backend.core.errors import ValidationError


class MissionStatus(str, Enum):
    PENDING = "PENDING"
    PLANNING = "PLANNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    SCHEDULED = "SCHEDULED"
    READY = "READY"
    RUNNING = "RUNNING"
    VALIDATING = "VALIDATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    PAUSED = "PAUSED"


ALLOWED_TRANSITIONS: dict[MissionStatus, set[MissionStatus]] = {
    MissionStatus.PENDING: {MissionStatus.PLANNING, MissionStatus.CANCELLED},
    MissionStatus.PLANNING: {MissionStatus.WAITING_APPROVAL, MissionStatus.READY, MissionStatus.FAILED, MissionStatus.CANCELLED},
    MissionStatus.WAITING_APPROVAL: {MissionStatus.READY, MissionStatus.CANCELLED},
    # A scheduled mission must be revalidated (SCHEDULED -> READY) before running:
    # SCHEDULED -> RUNNING is deliberately impossible.
    MissionStatus.SCHEDULED: {MissionStatus.READY, MissionStatus.CANCELLED},
    MissionStatus.READY: {MissionStatus.RUNNING, MissionStatus.SCHEDULED, MissionStatus.CANCELLED},
    MissionStatus.RUNNING: {MissionStatus.VALIDATING, MissionStatus.PAUSED, MissionStatus.FAILED, MissionStatus.CANCELLED},
    MissionStatus.PAUSED: {MissionStatus.RUNNING, MissionStatus.CANCELLED},
    MissionStatus.VALIDATING: {MissionStatus.COMPLETED, MissionStatus.FAILED},
    MissionStatus.FAILED: {MissionStatus.PLANNING},  # eligible retry, with idempotence checks
    MissionStatus.COMPLETED: set(),
    MissionStatus.CANCELLED: set(),
}

TERMINAL_STATUSES = {MissionStatus.COMPLETED, MissionStatus.CANCELLED}


def can_transition(current: MissionStatus | str, target: MissionStatus | str) -> bool:
    try:
        current_status = MissionStatus(current)
        target_status = MissionStatus(target)
    except ValueError:
        return False
    return target_status in ALLOWED_TRANSITIONS[current_status]


def assert_transition(current: MissionStatus | str, target: MissionStatus | str) -> MissionStatus:
    try:
        current_status = MissionStatus(current)
    except ValueError as exc:
        raise ValidationError("Unknown mission status", {"current": str(current)}) from exc
    if not can_transition(current_status, target):
        raise ValidationError(
            "Mission status transition not allowed",
            {"from": current_status.value, "to": str(target), "allowed": sorted(s.value for s in ALLOWED_TRANSITIONS[current_status])},
        )
    return MissionStatus(target)
