"""Tool health: real availability checks, history and change detection.

Checks only use the existing safe detection (`detect_version`,
`check_permissions`) - no intrusive operation is ever launched.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import ToolHealthCheck
from backend.security.audit import record_audit
from backend.tools.registry import tool_registry

MAX_HISTORY_PER_TOOL = 50


def _latest(db: Session, tool_id: str) -> ToolHealthCheck | None:
    return (
        db.query(ToolHealthCheck)
        .filter(ToolHealthCheck.tool_id == tool_id)
        .order_by(ToolHealthCheck.checked_at.desc())
        .first()
    )


def run_health_check(db: Session, tool_id: str, actor: str = "system") -> dict[str, Any]:
    spec = tool_registry.get(tool_id)  # whitelist enforced
    previous = _latest(db, tool_id)

    available, version, reason = spec.detect_version()
    permissions_ok, permission_reason = spec.check_permissions()
    if not available:
        status = "unavailable"
    elif not permissions_ok:
        status = "incompatible"
    else:
        status = "available"

    details = {
        "installed": available,
        "permissions_ok": permissions_ok,
        "binary": spec.binary if spec.builtin is None else "builtin",
        "requires_root": spec.requires_root,
        "category": spec.category,
    }
    row = ToolHealthCheck(status=status, tool_id=tool_id, version=version, reason=(reason or permission_reason or "")[:2000], details=details)
    db.add(row)
    db.commit()
    db.refresh(row)

    # Bounded retention per tool.
    rows = (
        db.query(ToolHealthCheck)
        .filter(ToolHealthCheck.tool_id == tool_id)
        .order_by(ToolHealthCheck.checked_at.desc())
        .offset(MAX_HISTORY_PER_TOOL)
        .all()
    )
    for old in rows:
        db.delete(old)
    if rows:
        db.commit()

    changes: list[str] = []
    if previous is not None:
        if previous.status != status:
            changes.append(f"statut {previous.status} → {status}")
        if (previous.version or None) != (version or None):
            changes.append(f"version {previous.version or 'inconnue'} → {version or 'inconnue'}")
        if previous.status in {"available"} and status == "unavailable":
            changes.append("outil devenu indisponible (retiré ou cassé)")
    record_audit(db, actor, "tool.health_check", tool_id, details={"status": status, "changes": changes})
    return {
        "tool_id": tool_id,
        "status": status,
        "version": version,
        "reason": row.reason,
        "details": details,
        "checked_at": row.checked_at.isoformat() if row.checked_at else None,
        "changes": changes,
        "first_check": previous is None,
    }


def run_all_health_checks(db: Session, actor: str = "system") -> dict[str, Any]:
    results = []
    for name in tool_registry.names():  # bounded: 28 tools
        results.append(run_health_check(db, name, actor=actor))
    by_status: dict[str, int] = {}
    for result in results:
        by_status[result["status"]] = by_status.get(result["status"], 0) + 1
    return {"checked": len(results), "by_status": by_status, "changed": [r["tool_id"] for r in results if r["changes"]], "results": results}


def health_history(db: Session, tool_id: str, limit: int = 50) -> dict[str, Any]:
    tool_registry.get(tool_id)
    rows = (
        db.query(ToolHealthCheck)
        .filter(ToolHealthCheck.tool_id == tool_id)
        .order_by(ToolHealthCheck.checked_at.desc())
        .limit(min(max(1, limit), MAX_HISTORY_PER_TOOL))
        .all()
    )
    return {
        "tool_id": tool_id,
        "checks": [
            {"id": r.id, "at": r.checked_at, "status": r.status, "version": r.version, "reason": r.reason, "details": r.details}
            for r in rows
        ],
        "retention": MAX_HISTORY_PER_TOOL,
        "note": "Historique des contrôles réels de disponibilité (aucune opération intrusive).",
    }


def catalog_with_health(db: Session) -> dict[str, Any]:
    from backend.tools.manager import tool_manager

    catalog = tool_manager.catalog(db)
    for fiche in catalog["tools"]:
        latest = _latest(db, fiche["tool_id"])
        fiche["health"] = (
            {"status": latest.status, "checked_at": latest.checked_at.isoformat() if latest.checked_at else None, "version": latest.version}
            if latest
            else {"status": "never_checked", "checked_at": None, "version": None}
        )
    catalog["health_note"] = "Santé issue du dernier contrôle réel enregistré (jamais supposée)."
    return catalog
