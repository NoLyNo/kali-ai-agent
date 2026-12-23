"""Mission submission, tracking and cancellation (central orchestrator)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import User
from backend.orchestration.core_orchestrator import central_orchestrator
from backend.orchestration.engine_selector import selector_status
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["missions"])


class MissionCreate(BaseModel):
    objective: str = Field(min_length=3, max_length=2000)
    target: str | None = Field(default=None, max_length=64)
    context: dict = Field(default_factory=dict)


class MissionPlanRequest(BaseModel):
    objective: str = Field(min_length=3, max_length=2000)
    target: str | None = Field(default=None, max_length=64)
    context: dict = Field(default_factory=dict)


@router.get("/missions/engines")
def engines(_: User = Depends(require_permission("read"))):
    return selector_status()


@router.get("/missions/runner-status")
def runner_status(_: User = Depends(require_permission("read"))):
    from backend.orchestration.runner import mission_runner

    return mission_runner.status()


@router.get("/missions/coordinators")
def coordinators(_: User = Depends(require_permission("read"))):
    from backend.orchestration.coordinators import coordinator_catalog

    return coordinator_catalog()


@router.post("/missions", status_code=201)
def create_mission(
    body: MissionCreate,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    return central_orchestrator.submit_mission(
        db,
        objective=body.objective,
        target=body.target,
        owner=actor.username,
        context=body.context,
    )


@router.get("/missions")
def list_missions(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return central_orchestrator.list_missions(db, limit)


@router.post("/missions/plan")
def plan_mission(
    body: MissionPlanRequest,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    """Build and preview a plan WITHOUT creating any mission."""
    from backend.core.errors import PolicyDenied
    from backend.orchestration.analyzer import analyze_request
    from backend.orchestration.mission_plan import build_mission_plan

    from backend.execution_intelligence import analyze_plan

    analysis = analyze_request(db, body.objective, body.target)
    if analysis.requires_target and not analysis.scope_valid:
        raise PolicyDenied(analysis.scope_reason, {"target": analysis.target})
    plan = build_mission_plan(db, analysis, "preview", body.context)
    return {
        "analysis": analysis.to_dict(),
        "plan": plan.model_dump(mode="json"),
        "execution_intelligence": analyze_plan(db, plan),
        "dry_run_available": True,
        "note": "Aperçu uniquement : aucune mission n'a été créée, aucun outil exécuté.",
    }


@router.get("/missions/{mission_id}/intelligence")
def mission_intelligence(
    mission_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Aggregated agent results with conflicts and recovery hints (read-only)."""
    from backend.ai_assistant.intelligence.agent_intelligence import aggregate_mission_results

    return aggregate_mission_results(db, mission_id)


@router.get("/missions/{mission_id}/plan")
def get_mission_plan(
    mission_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.core.errors import NotFound
    from backend.database.models import Mission
    from backend.database.repository import get_or_404

    mission = get_or_404(db, Mission, mission_id)
    stored = (mission.plan or {}).get("mission_plan")
    if stored is None:
        raise NotFound("No stored plan for this mission", {"mission_id": mission_id})
    return stored


@router.post("/missions/{mission_id}/dry-run")
def dry_run_mission(
    mission_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    """Validate the plan against real state - no tool is ever executed."""
    from backend.contracts.mission_plan import MissionPlan as MissionPlanContract
    from backend.core.errors import NotFound
    from backend.database.models import Mission
    from backend.database.repository import get_or_404
    from backend.orchestration.mission_plan import dry_run_plan
    from backend.security.audit import record_audit

    mission = get_or_404(db, Mission, mission_id)
    stored = (mission.plan or {}).get("mission_plan")
    if stored is None:
        raise NotFound("No stored plan for this mission", {"mission_id": mission_id})
    plan = MissionPlanContract.model_validate(stored)
    result = dry_run_plan(db, plan, actor)
    record_audit(db, actor.username, "mission.dry_run", mission_id, details={"would_execute": result["would_execute"], "blocking": len(result["blocking"])})
    return result


@router.post("/missions/{mission_id}/approve")
def approve_mission(
    mission_id: str,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    from datetime import datetime, timezone

    from backend.contracts import MissionStatus
    from backend.core.errors import Conflict
    from backend.database.models import ApprovalRequest, Mission
    from backend.database.repository import get_or_404
    from backend.orchestration.task_manager import task_manager
    from backend.security.audit import record_audit

    mission = get_or_404(db, Mission, mission_id)
    if mission.status != MissionStatus.WAITING_APPROVAL.value:
        raise Conflict("Mission is not waiting for approval", {"status": mission.status})
    pending = db.query(ApprovalRequest).filter(ApprovalRequest.target_id == mission_id, ApprovalRequest.status == "pending").first()
    if pending is not None:
        pending.status = "approved"
        pending.decided_by = actor.username
        pending.decided_at = datetime.now(timezone.utc)
    task_manager.transition_mission(db, mission, MissionStatus.READY, note=f"approuvée par {actor.username}")
    record_audit(db, actor.username, "mission.approve", mission_id)
    return {"id": mission.id, "status": mission.status}


@router.post("/missions/{mission_id}/reject")
def reject_mission(
    mission_id: str,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    from datetime import datetime, timezone

    from backend.contracts import MissionStatus
    from backend.core.errors import Conflict
    from backend.database.models import ApprovalRequest, Mission
    from backend.database.repository import get_or_404
    from backend.orchestration.task_manager import task_manager
    from backend.security.audit import record_audit

    mission = get_or_404(db, Mission, mission_id)
    if mission.status != MissionStatus.WAITING_APPROVAL.value:
        raise Conflict("Mission is not waiting for approval", {"status": mission.status})
    pending = db.query(ApprovalRequest).filter(ApprovalRequest.target_id == mission_id, ApprovalRequest.status == "pending").first()
    if pending is not None:
        pending.status = "rejected"
        pending.decided_by = actor.username
        pending.decided_at = datetime.now(timezone.utc)
    task_manager.transition_mission(db, mission, MissionStatus.CANCELLED, note=f"rejetée par {actor.username}")
    record_audit(db, actor.username, "mission.reject", mission_id)
    return {"id": mission.id, "status": mission.status}


@router.get("/missions/{mission_id}")
def get_mission(
    mission_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return central_orchestrator.get_mission(db, mission_id)


@router.post("/missions/{mission_id}/run")
def run_mission(
    mission_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    from backend.orchestration.runner import mission_runner

    return mission_runner.start(db, mission_id, actor.username)


@router.post("/missions/{mission_id}/stop")
def stop_mission(
    mission_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    from backend.orchestration.runner import mission_runner

    return mission_runner.stop(db, mission_id, actor.username)


@router.post("/missions/{mission_id}/cancel")
def cancel_mission(
    mission_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    return central_orchestrator.cancel_mission(db, mission_id, actor.username)
