"""Remediation Center: sourced plans, human approval, controlled execution, verification."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import RemediationDecision, RemediationPlanRequest
from backend.database.base import get_db
from backend.database.models import RemediationPlan, User
from backend.database.repository import get_or_404, list_all
from backend.security.rbac import require_permission
from backend.vulnerabilities.remediation import approve_plan, create_plan, execute_plan, verify_plan

router = APIRouter(prefix="/api/v1/remediation", tags=["remediation"])


@router.post("/plan", status_code=201)
def create_remediation_plan(
    body: RemediationPlanRequest,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    plan = create_plan(db, body.finding_id, actor.username)
    return {
        "id": plan.id,
        "finding_id": plan.finding_id,
        "status": plan.status,
        "priority": plan.priority,
        "problem": plan.problem,
        "recommended_solution": plan.recommended_solution,
        "official_source": plan.official_source,
        "commands_verified": plan.commands_verified,
        "rollback_procedure": plan.rollback_procedure,
    }


@router.get("/plans")
def get_plans(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, RemediationPlan, limit=limit)


@router.post("/{plan_id}/approve")
def approve_remediation_plan(
    plan_id: str,
    body: RemediationDecision,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    return approve_plan(db, plan_id, body.decision, body.justification, actor.username)


@router.post("/{plan_id}/execute")
def execute_remediation_plan(
    plan_id: str,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    return execute_plan(db, plan_id, actor.username)


@router.post("/{plan_id}/verify")
def verify_remediation_plan(
    plan_id: str,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    return verify_plan(db, plan_id, actor.username)
