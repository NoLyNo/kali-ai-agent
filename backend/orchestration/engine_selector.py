"""Engine Selector: deterministic, configurable and traceable choice between the
Python Custom Engine and the optional LangGraph Engine."""

from __future__ import annotations

from typing import Any

from backend.orchestration.planner import MissionPlan

COMPLEXITY_THRESHOLD = 3  # tasks


def langgraph_available() -> bool:
    try:
        import langgraph  # noqa: F401

        return True
    except ImportError:
        return False


def select_engine(plan: MissionPlan, requires_approval: bool = False) -> tuple[str, str]:
    """Return (engine, human-readable reason). Never runs anything."""
    reasons: list[str] = []
    if len(plan.tasks) >= COMPLEXITY_THRESHOLD:
        reasons.append(f"{len(plan.tasks)} tâches (≥ {COMPLEXITY_THRESHOLD})")
    if any(t.input.get("depends_on") for t in plan.tasks):
        reasons.append("dépendances entre tâches")
    if requires_approval:
        reasons.append("validation humaine requise")
    if plan.parallelizable:
        reasons.append("tâches parallélisables")

    if not reasons:
        return "python", "Mission simple : moteur Python (une tâche sans dépendance)."
    if not langgraph_available():
        return "python", f"Moteur Python : LangGraph non installé ({', '.join(reasons)})."
    return "langgraph", f"Moteur LangGraph : mission complexe ({', '.join(reasons)})."


def selector_status() -> dict[str, Any]:
    return {
        "langgraph_available": langgraph_available(),
        "complexity_threshold": COMPLEXITY_THRESHOLD,
        "rules": [
            "Python si une seule tâche sans dépendance ni approbation.",
            "LangGraph si ≥ 3 tâches, dépendances, approbation humaine ou parallélisme (et LangGraph installé).",
            "Repli automatique sur Python avec raison tracée si LangGraph est indisponible.",
        ],
        "note": "La sélection ne dépend d'aucun LLM.",
    }
