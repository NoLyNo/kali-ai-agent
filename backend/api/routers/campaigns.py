"""Red Team campaign lifecycle: create, approve, execute, stop, report."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.assessments.campaigns import campaign_runner, create_campaign, decide_campaign, submit_for_approval
from backend.api.schemas import CampaignCreate, CampaignDecision
from backend.database.base import get_db
from backend.database.models import SecurityCampaign, User
from backend.database.repository import get_or_404, list_all
from backend.reporting.generator import generate_report
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/campaigns", tags=["campaigns"])


@router.get("")
def get_campaigns(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, SecurityCampaign, limit=limit)


@router.get("/status")
def runner_status(_: User = Depends(require_permission("read"))):
    return campaign_runner.status()


@router.post("", status_code=201)
def create(
    body: CampaignCreate,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    campaign = create_campaign(
        db,
        name=body.name,
        objective=body.objective,
        level=body.level,
        target=body.target,
        allowed_tools=body.allowed_tools,
        risk_level=body.risk_level,
        actor=actor.username,
    )
    return {
        "id": campaign.id,
        "name": campaign.name,
        "level": campaign.level,
        "target": campaign.authorized_scope,
        "approval_status": campaign.approval_status,
        "execution_status": campaign.execution_status,
        "risk_level": campaign.risk_level,
        "owner": campaign.owner_id,
    }


@router.get("/{campaign_id}")
def get_campaign(
    campaign_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    campaign = get_or_404(db, SecurityCampaign, campaign_id)
    return {
        "id": campaign.id,
        "name": campaign.name,
        "objective": campaign.objective,
        "level": campaign.level,
        "authorized_scope": campaign.authorized_scope,
        "allowed_tools": campaign.allowed_tools,
        "risk_level": campaign.risk_level,
        "approval_status": campaign.approval_status,
        "execution_status": campaign.execution_status,
        "owner_id": campaign.owner_id,
        "start_time": campaign.start_time,
        "end_time": campaign.end_time,
        "evidence": campaign.evidence,
        "results": campaign.results,
        "report_id": campaign.report_id,
        "created_at": campaign.created_at,
    }


@router.post("/{campaign_id}/submit")
def submit(
    campaign_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    request = submit_for_approval(db, campaign_id, actor.username)
    return {"approval_id": request.id, "status": request.status, "action_type": request.action_type}


@router.post("/{campaign_id}/decision")
def decide(
    campaign_id: str,
    body: CampaignDecision,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    return decide_campaign(db, campaign_id, body.decision, body.justification, actor.username)


@router.post("/{campaign_id}/start")
def start(
    campaign_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    return campaign_runner.start(db, campaign_id, actor.username)


@router.post("/{campaign_id}/stop")
def stop(
    campaign_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    return campaign_runner.stop(db, campaign_id, actor.username)


@router.post("/{campaign_id}/report")
def report(
    campaign_id: str,
    actor: User = Depends(require_permission("report")),
    db: Session = Depends(get_db),
):
    campaign = get_or_404(db, SecurityCampaign, campaign_id)
    result = generate_report(db, title=f"Campagne Red Team · {campaign.name}", report_type="redteam", fmt="html", actor=actor.username)
    campaign.report_id = result["id"]
    db.commit()
    return {"campaign_id": campaign.id, "report_id": result["id"], "file_path": result["file_path"]}
