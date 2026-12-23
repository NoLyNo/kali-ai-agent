"""Assistant Mission Planner: preview of the mission the assistant would submit.

It reuses the orchestration analyzer/planner/selector. It NEVER creates or runs
a mission itself - creation is done by the Central Orchestrator in a later phase.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.orchestration.analyzer import RequestAnalysis
from backend.orchestration.engine_selector import select_engine
from backend.orchestration.planner import build_plan

PREVIEW_MISSION_ID = "preview"


class AssistantMissionPlanner:
    def preview(self, db: Session, analysis: RequestAnalysis) -> dict[str, Any]:
        plan = build_plan(analysis, PREVIEW_MISSION_ID)
        requires_approval = analysis.risk_level in {"high", "critical"}
        engine, engine_reason = select_engine(plan, requires_approval=requires_approval)
        return {
            "mission_intent": analysis.intent,
            "target": analysis.target,
            "risk_level": analysis.risk_level,
            "engine": engine,
            "engine_reason": engine_reason,
            "requires_approval": requires_approval,
            "task_count": len(plan.tasks),
            "tasks": plan.to_dict()["tasks"],
            "success_criteria": plan.success_criteria,
            "stop_conditions": plan.stop_conditions,
            "warnings": plan.warnings,
            "executed": False,
            "note": "Aperçu uniquement : aucune mission n'a été créée ni exécutée.",
        }


assistant_mission_planner = AssistantMissionPlanner()
