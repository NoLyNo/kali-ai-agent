"""Tool compatibility engine: can this tool really run here, and why?

Every check is recorded with its real outcome. A tool is never assumed
installed or compatible.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import ToolState
from backend.tools.manager import DEFAULT_METADATA, TOOL_METADATA
from backend.tools.registry import tool_registry

STATUSES = (
    "INSTALLED",
    "NOT_INSTALLED",
    "AVAILABLE",
    "UNAVAILABLE",
    "VERSION_UNKNOWN",
    "DEPENDENCY_MISSING",
    "INCOMPATIBLE",
    "DISABLED",
)


def check_compatibility(db: Session, tool_id: str) -> dict[str, Any]:
    spec = tool_registry.get(tool_id)  # whitelist enforced
    detected = next(t for t in tool_registry.status() if t["name"] == tool_id)
    meta = {**DEFAULT_METADATA, **TOOL_METADATA.get(tool_id, {})}
    state = db.query(ToolState).filter(ToolState.tool == tool_id).first()
    enabled = True if state is None else bool(state.enabled)

    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    add("existe dans la liste blanche", True, tool_id)
    add("exécutable accessible", bool(detected["installed"]), f"{detected['binary']}{' · ' + detected['reason'] if detected['reason'] else ''}")
    add("permissions suffisantes", bool(detected["permissions_ok"]), f"requires_root={detected['requires_root']}")
    version_known = bool(detected["version"])
    add("version connue", version_known, detected["version"] or "inconnue")

    status_list = tool_registry.status()
    dependencies = [
        {"tool": dep, "available": next((t["available"] for t in status_list if t["name"] == dep or t["binary"] == dep), False)}
        for dep in meta.get("deps", [])
    ]
    add("dépendances disponibles", all(d["available"] for d in dependencies), ", ".join(f"{d['tool']}={'oui' if d['available'] else 'non'}" for d in dependencies) or "aucune")

    parsable = bool(spec.parser or spec.builtin)
    add("sortie exploitable", parsable, "parseur déclaré" if spec.parser else "builtin structuré" if spec.builtin else "sortie brute non parsée")
    add("activé par l'administrateur", enabled, "interrupteur admin (Tool Manager)")

    if not enabled:
        status = "DISABLED"
        reason = "Outil désactivé par l'administrateur"
    elif not detected["installed"]:
        status = "NOT_INSTALLED"
        reason = detected["reason"] or "Binaire absent"
    elif dependencies and not all(d["available"] for d in dependencies):
        status = "DEPENDENCY_MISSING"
        reason = "Dépendance manquante : " + ", ".join(d["tool"] for d in dependencies if not d["available"])
    elif not detected["permissions_ok"]:
        status = "INCOMPATIBLE"
        reason = detected["reason"] or "Permissions insuffisantes pour cette opération"
    elif not version_known:
        status = "VERSION_UNKNOWN"
        reason = "Version non détectée : compatibilité non prouvée"
    elif detected["available"]:
        status = "AVAILABLE"
        reason = "Toutes les vérifications sont passées"
    else:
        status = "UNAVAILABLE"
        reason = detected["reason"] or "Outil non disponible"

    return {
        "tool_id": tool_id,
        "status": status,
        "reason": reason,
        "checks": checks,
        "installed": detected["installed"],
        "available": detected["available"],
        "enabled": enabled,
        "statuses_supported": list(STATUSES),
    }
