"""Central Orchestrator: analyze → plan → select engine → persist mission.

Execution engines are wired in the next phase; this layer guarantees that a
mission is never persisted without a validated analysis and a whitelisted plan.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts import MissionStatus
from backend.core.errors import PolicyDenied
from backend.database.models import ApprovalRequest, Mission, MissionTask
from backend.orchestration.analyzer import analyze_request
from backend.orchestration.engine_selector import select_engine
from backend.orchestration.planner import build_plan
from backend.orchestration.task_manager import task_manager
from backend.security.audit import record_audit

HIGH_RISK = {"high", "critical"}


def _mission_view(mission: Mission, tasks: list[MissionTask], engine_reason: str, include_results: bool = False) -> dict[str, Any]:
    return {
        "id": mission.id,
        "objective": mission.objective,
        "scope": mission.scope,
        "status": mission.status,
        "engine": mission.engine,
        "engine_reason": engine_reason,
        "risk_level": mission.risk_level,
        "owner": mission.owner_id,
        "created_at": mission.created_at,
        "tasks": [
            {
                "id": t.id,
                "agent_id": t.agent_id,
                "task_type": t.task_type,
                "status": t.status,
                "priority": t.priority,
                "depends_on": t.depends_on,
                "attempts": t.attempts,
                "error": (t.error or "")[:300] if t.error else None,
                **({"result": t.result} if include_results else {}),
            }
            for t in tasks
        ],
    }


class CentralOrchestrator:
    def submit_mission(
        self,
        db: Session,
        *,
        objective: str,
        target: str | None,
        owner: str,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        analysis = analyze_request(db, objective, target)
        if analysis.requires_target and not analysis.scope_valid:
            raise PolicyDenied(analysis.scope_reason, {"target": analysis.target})

        mission = task_manager.create_mission(
            db,
            objective=objective,
            scope=analysis.target or "",
            owner=owner,
            risk_level=analysis.risk_level,
            plan={"analysis": analysis.to_dict()},
        )
        task_manager.transition_mission(db, mission, MissionStatus.PLANNING)

        plan = build_plan(analysis, mission.id, context)
        requires_approval = analysis.risk_level in HIGH_RISK
        engine, engine_reason = select_engine(plan, requires_approval=requires_approval)

        from backend.orchestration.coordinators import coordinators_for_plan
        from backend.orchestration.mission_plan import build_mission_plan

        coordinators = coordinators_for_plan(plan.tasks)
        mission_plan = build_mission_plan(db, analysis, mission.id, context)
        mission.engine = engine
        mission.engine_reason = engine_reason[:256]
        mission.plan = {
            **(mission.plan or {}),
            "plan": plan.to_dict(),
            "engine_reason": engine_reason,
            "coordinators": [c.domain for c in coordinators],
            "mission_plan": mission_plan.model_dump(mode="json"),
        }
        db.commit()

        rows = task_manager.add_tasks(db, mission, plan.tasks)

        approval_id = None
        if requires_approval:
            request = ApprovalRequest(
                action_type="mission_execution",
                target_type="mission",
                target_id=mission.id,
                justification=f"Mission à risque {analysis.risk_level} : {objective[:300]}",
                payload={"intent": analysis.intent, "target": analysis.target, "tasks": len(plan.tasks)},
                requested_by=owner,
            )
            db.add(request)
            db.commit()
            db.refresh(request)
            approval_id = request.id
            task_manager.transition_mission(db, mission, MissionStatus.WAITING_APPROVAL, note="approbation humaine requise")
        else:
            task_manager.transition_mission(db, mission, MissionStatus.READY)

        record_audit(db, owner, "mission.submit", mission.id, details={"intent": analysis.intent, "risk": analysis.risk_level, "engine": engine, "tasks": len(rows)})
        view = _mission_view(mission, rows, engine_reason)
        view["analysis"] = analysis.to_dict()
        view["plan"] = plan.to_dict()
        view["coordinators"] = [{"domain": c.domain, "name": c.name, "agent_count": len(c.agent_ids())} for c in coordinators]
        view["approval_id"] = approval_id
        return view

    def get_mission(self, db: Session, mission_id: str) -> dict[str, Any]:
        mission = task_manager.get_mission(db, mission_id)
        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).order_by(MissionTask.created_at).all()
        view = _mission_view(mission, tasks, mission.engine_reason or "", include_results=True)
        checkpoint = task_manager.latest_checkpoint(db, mission_id)
        view["last_checkpoint"] = {"id": checkpoint.id, "at": checkpoint.created_at.isoformat(), "state": checkpoint.state} if checkpoint else None
        pending = (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.target_id == mission_id, ApprovalRequest.status == "pending")
            .order_by(ApprovalRequest.created_at.desc())
            .first()
        )
        view["approval_id"] = pending.id if pending else None
        return view

    def list_missions(self, db: Session, limit: int = 50) -> list[dict[str, Any]]:
        missions = db.query(Mission).order_by(Mission.created_at.desc()).limit(min(limit, 200)).all()
        return [
            {
                "id": m.id,
                "objective": m.objective[:160],
                "status": m.status,
                "engine": m.engine,
                "risk_level": m.risk_level,
                "owner": m.owner_id,
                "created_at": m.created_at,
                "finished_at": m.finished_at,
            }
            for m in missions
        ]

    def cancel_mission(self, db: Session, mission_id: str, actor: str) -> dict[str, Any]:
        mission = task_manager.get_mission(db, mission_id)
        mission = task_manager.cancel_mission(db, mission, actor=actor)
        record_audit(db, actor, "mission.cancel", mission_id)
        return {"id": mission.id, "status": mission.status}


central_orchestrator = CentralOrchestrator()
