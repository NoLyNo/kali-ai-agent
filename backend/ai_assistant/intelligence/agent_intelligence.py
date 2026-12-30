"""Mission & agent intelligence: aggregation, evidence reconciliation, conflicts, recovery.

Reads the real mission tasks produced by the existing orchestration engine. It
never executes anything and never invents a result: missing or failed results
are reported as such.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import Mission, MissionTask

# Metrics that can legitimately be reported by several agents in one mission.
RECONCILED_METRICS = ("hosts", "services_found", "alerts_created", "created", "updated", "potential", "unverified", "imported")


def _alternatives(db: Session, tool: str) -> list[str]:
    """Available alternatives for the capabilities of an unavailable tool."""
    from backend.kali_tools.intelligence import compare_tools
    from backend.tools.manager import DEFAULT_METADATA, TOOL_METADATA

    capabilities = ({**DEFAULT_METADATA, **TOOL_METADATA.get(tool, {})}).get("capabilities") or []
    alternatives: set[str] = set()
    for capability in capabilities[:2]:
        comparison = compare_tools(db, capability)
        alternatives.update(t["tool_id"] for t in comparison["tools"] if t["available"] and t["tool_id"] != tool)
    return sorted(alternatives)[:3]


def _collect_tools(db: Session, tasks: list[MissionTask]) -> dict[str, Any]:
    """What each task really used (from persisted results) and what was unavailable."""
    used: set[str] = set()
    unavailable: dict[str, str] = {}
    for task in tasks:
        result = task.result or {}
        data = result.get("data") if isinstance(result, dict) else None
        if not isinstance(data, dict):
            continue
        for key in ("tool", "tool_used"):
            if data.get(key):
                used.add(str(data[key]))
        for attempt in data.get("attempts") or []:
            if not isinstance(attempt, dict):
                continue
            name = str(attempt.get("tool") or "")
            if not name:
                continue
            if attempt.get("status") == "ok":
                used.add(name)
            elif attempt.get("status") == "unavailable":
                unavailable.setdefault(name, str(attempt.get("reason") or "indisponible"))
    return {
        "used": sorted(used),
        "unavailable": [
            {"tool": tool, "reason": reason[:200], "alternatives": _alternatives(db, tool)}
            for tool, reason in sorted(unavailable.items())
            if tool not in used
        ][:10],
        "note": "Outils réellement utilisés et indisponibles déclarés ; alternatives issues du registre réel.",
    }


def _extract_metrics(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    metrics: dict[str, Any] = {}
    for key in RECONCILED_METRICS:
        value = data.get(key)
        if isinstance(value, list):
            metrics[key] = len(value)
        elif isinstance(value, int):
            metrics[key] = value
    return metrics


def aggregate_mission_results(db: Session, mission_id: str) -> dict[str, Any]:
    mission = db.get(Mission, mission_id)
    if mission is None:
        raise NotFound("Mission not found", {"mission_id": mission_id})
    tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).order_by(MissionTask.created_at).all()

    completed = [t for t in tasks if t.status == "COMPLETED"]
    failed = [t for t in tasks if t.status == "FAILED"]
    pending = [t for t in tasks if t.status in {"PENDING", "READY", "RUNNING"}]

    metric_sources: dict[str, list[dict[str, Any]]] = {}
    evidence_references: set[str] = set()
    for task in completed:
        result = task.result or {}
        data = result.get("data") if isinstance(result, dict) else None
        for metric, value in _extract_metrics(data).items():
            metric_sources.setdefault(metric, []).append({"task_id": task.id, "agent": task.agent_id, "value": value})
        for reference in (result.get("trace_id"), result.get("run_id")) if isinstance(result, dict) else ():
            if reference:
                evidence_references.add(f"run:{reference}")

    conflicts = [
        {"metric": metric, "values": entries, "explanation": f"Valeurs divergentes pour '{metric}' entre agents : à réconcilier avant conclusion."}
        for metric, entries in metric_sources.items()
        if len({str(e["value"]) for e in entries}) > 1
    ]
    metrics = {metric: sorted({e["value"] for e in entries}) for metric, entries in metric_sources.items()}

    recovery = [
        {
            "task_id": task.id,
            "agent": task.agent_id,
            "status": task.status,
            "attempts": task.attempts or 0,
            "max_attempts": task.max_attempts or 1,
            "retry_eligible": (task.attempts or 0) < (task.max_attempts or 1),
            "action": "relancer ou re-planifier après analyse de l'erreur" if (task.attempts or 0) < (task.max_attempts or 1) else "tentatives épuisées : intervention humaine requise",
            "error": (task.error or "")[:300],
        }
        for task in failed
    ]

    return {
        "mission_id": mission.id,
        "status": mission.status,
        "engine": mission.engine,
        "tasks_total": len(tasks),
        "completed": len(completed),
        "failed": len(failed),
        "pending": len(pending),
        "agents": sorted({t.agent_id for t in tasks}),
        "metrics": metrics,
        "conflicts": conflicts,
        "recovery": recovery,
        "evidence_references": sorted(evidence_references),
        "tools": _collect_tools(db, tasks),
        "verification": {
            "all_tasks_completed": len(tasks) > 0 and len(completed) == len(tasks),
            "any_failed": bool(failed),
            "has_results": bool(completed),
        },
        "note": "Agrégation des résultats réellement enregistrés ; un échec n'est jamais masqué et un conflit de métrique n'est jamais résolu silencieusement.",
    }
