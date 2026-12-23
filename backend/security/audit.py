"""Immutable-style audit trail for sensitive actions."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.logging import get_logger
from backend.database.models import AuditLog

log = get_logger("audit")


def record_audit(
    db: Session,
    actor: str,
    action: str,
    target: str = "",
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(actor=actor, action=action, target=target, outcome=outcome, details=details or {})
    db.add(entry)
    db.commit()
    log.info("audit", extra={"user": actor, "event": action, "target": target, "outcome": outcome})
    return entry
