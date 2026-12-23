"""Execution Intelligence: tool choice, redundancy, ordering and resource forecast.

Advisory only: it explains choices and warns, it never executes anything and
never overrides authorization rules.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts.mission_plan import MissionPlan
from backend.database.models import ScanResult
from backend.kali_tools.intelligence import select_tool
from backend.resources.manager import resource_manager

ACTION_CAPABILITY: dict[str, str] = {
    "discover": "host_discovery",
    "scan": "network_scan",
    "probe": "latency_measure",
    "capture": "packet_capture",
}

HEAVY_TOOL_IDS = {"tshark", "tcpdump", "nmap", "nikto", "testssl.sh"}


def recommend_tools(db: Session, plan: MissionPlan) -> list[dict[str, Any]]:
    recommendations = []
    for step in plan.execution_steps:
        capability = ACTION_CAPABILITY.get(step.action)
        if not capability:
            recommendations.append({"step_id": step.step_id, "capability": None, "selected": None, "explanation": "Action d'analyse locale : aucun outil réseau requis."})
            continue
        selection = select_tool(db, capability)
        recommendations.append(
            {
                "step_id": step.step_id,
                "capability": capability,
                "selected": (selection.get("selected") or {}).get("tool_id"),
                "explanation": selection["explanation"],
                "alternatives": [t["tool_id"] for t in selection.get("alternatives", [])][:3],
            }
        )
    return recommendations


def detect_redundant_scans(db: Session, target: str | None, within_minutes: int = 30) -> dict[str, Any]:
    if not target:
        return {"redundant": False, "reason": "aucune cible réseau dans le plan"}
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=within_minutes)
    recent = (
        db.query(ScanResult)
        .filter(ScanResult.target == target, ScanResult.created_at >= cutoff)
        .order_by(ScanResult.created_at.desc())
        .all()
    )
    return {
        "redundant": bool(recent),
        "target": target,
        "recent_scans": len(recent),
        "window_minutes": within_minutes,
        "last_tool": recent[0].tool if recent else None,
        "last_at": recent[0].created_at.isoformat() if recent and recent[0].created_at else None,
        "reason": (
            f"{len(recent)} scan(s) récent(s) sur {target} : vérifiez s'ils sont encore exploitables avant de relancer."
            if recent
            else "aucun scan récent sur cette cible"
        ),
    }


def optimize_order(plan: MissionPlan) -> dict[str, Any]:
    order: list[str] = []
    done: set[str] = set()
    remaining = {step.step_id: step for step in plan.execution_steps}
    while remaining:
        progressed = False
        for step_id, step in list(remaining.items()):
            if all(dependency in done for dependency in step.depends_on):
                order.append(step_id)
                done.add(step_id)
                remaining.pop(step_id)
                progressed = True
        if not progressed:
            return {"order": [], "valid": False, "reason": "cycle de dépendances détecté : plan invalide"}
    heavy = [step.step_id for step in plan.execution_steps if step.tool_id in HEAVY_TOOL_IDS]
    return {
        "order": order,
        "valid": True,
        "heavy_steps": heavy,
        "rationale": "Ordre topologique des dépendances ; les étapes lourdes restent sérialisées par le Resource Manager (8 Go).",
    }


def forecast_resources(plan: MissionPlan) -> dict[str, Any]:
    snapshot = resource_manager.snapshot()
    available = snapshot["ram"]["available_mb"]
    required = plan.resource_estimate.ram_mb
    if available < required:
        verdict, recommendation = "critical", "RAM insuffisante : attendez ou arrêtez des services lourds avant d'exécuter."
    elif available < required * 2:
        verdict, recommendation = "warn", "RAM juste : exécution strictement séquentielle recommandée."
    else:
        verdict, recommendation = "ok", "Ressources suffisantes pour le plan estimé."
    return {
        "verdict": verdict,
        "ram_available_mb": available,
        "ram_estimate_mb": required,
        "duration_estimate_seconds": plan.resource_estimate.duration_seconds,
        "profile": snapshot["profile"],
        "concurrency_limit": snapshot["concurrency"]["limit"],
        "recommendation": recommendation,
        "assumptions": plan.resource_estimate.assumptions,
    }


def analyze_plan(db: Session, plan: MissionPlan) -> dict[str, Any]:
    return {
        "tool_recommendations": recommend_tools(db, plan),
        "redundancy": detect_redundant_scans(db, plan.scope),
        "execution_order": optimize_order(plan),
        "resource_forecast": forecast_resources(plan),
        "note": "Analyse d'exécution : aucune action réseau, aucun outil lancé, aucune décision d'autorisation modifiée.",
    }
