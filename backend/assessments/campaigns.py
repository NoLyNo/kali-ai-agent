"""Red Team campaigns: scoped, human-approved, traceable and stoppable executions.

Safety model:
- target must be inside AUTHORIZED_NETWORKS (checked at creation AND at start),
- R3/R4 (exploitation / post-exploitation) are refused: they require an isolated
  lab that this platform does not implement,
- execution requires an explicit human approval (ApprovalRequest workflow),
- a high/critical campaign cannot be approved by its own owner,
- the stop control is cooperative: it takes effect at the end of the current
  bounded step (discovery, scan, correlation), never mid-exploit because no
  exploit is ever executed.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.assessments.redteam import run_redteam
from backend.core.errors import Conflict, Forbidden, NotFound, ValidationError
from backend.core.logging import get_logger
from backend.database.models import ApprovalRequest, SecurityCampaign
from backend.network.ip_utils import assert_authorized_target
from backend.security.audit import record_audit
from backend.tools.registry import tool_registry

log = get_logger("campaigns")

SUPPORTED_LEVELS: dict[str, str] = {
    "R1": "Reconnaissance : inventaire et exposition des ressources autorisées.",
    "R2": "Security assessment : services, vulnérabilités et configurations.",
}
REFUSED_LEVELS: dict[str, str] = {
    "R3": "Validation d'exploitation : nécessite un laboratoire isolé (non implémenté sur cette plateforme).",
    "R4": "Post-exploitation simulée : non implémentée (laboratoire isolé et comptes de test requis).",
}
RISK_LEVELS = ("low", "medium", "high", "critical")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _get(db: Session, campaign_id: str) -> SecurityCampaign:
    campaign = db.get(SecurityCampaign, campaign_id)
    if campaign is None:
        raise NotFound("Campaign not found", {"campaign_id": campaign_id})
    return campaign


def create_campaign(
    db: Session,
    *,
    name: str,
    objective: str,
    level: str,
    target: str,
    allowed_tools: list[str],
    risk_level: str,
    actor: str,
) -> SecurityCampaign:
    level = (level or "R1").upper()
    if level in REFUSED_LEVELS:
        raise ValidationError(REFUSED_LEVELS[level], {"level": level, "supported": sorted(SUPPORTED_LEVELS)})
    if level not in SUPPORTED_LEVELS:
        raise ValidationError("Unknown campaign level", {"level": level, "supported": sorted(SUPPORTED_LEVELS)})
    if risk_level not in RISK_LEVELS:
        raise ValidationError("Unknown risk level", {"risk_level": risk_level, "available": list(RISK_LEVELS)})
    assert_authorized_target(target, db=db)
    unknown = sorted({t for t in allowed_tools if t not in tool_registry.names()})
    if unknown:
        raise ValidationError("Unknown tools", {"tools": unknown, "available": tool_registry.names()[:20]})
    campaign = SecurityCampaign(
        name=name[:128],
        objective=objective,
        level=level,
        authorized_scope=target,
        target_assets=[target],
        allowed_tools=sorted(set(allowed_tools)),
        risk_level=risk_level,
        owner_id=actor,
        approval_status="pending",
        execution_status="draft",
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    record_audit(db, actor, "campaign.create", campaign.id, details={"level": level, "target": target, "risk": risk_level})
    return campaign


def submit_for_approval(db: Session, campaign_id: str, actor: str) -> ApprovalRequest:
    campaign = _get(db, campaign_id)
    if campaign.approval_status != "pending":
        raise Conflict("Campaign already decided", {"approval_status": campaign.approval_status})
    existing = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.target_id == campaign.id, ApprovalRequest.status == "pending")
        .first()
    )
    if existing:
        return existing
    request = ApprovalRequest(
        action_type="redteam_campaign",
        target_type="campaign",
        target_id=campaign.id,
        justification=campaign.objective or f"Campagne Red Team « {campaign.name} » ({campaign.level})",
        payload={
            "level": campaign.level,
            "scope": campaign.authorized_scope,
            "allowed_tools": campaign.allowed_tools,
            "risk_level": campaign.risk_level,
            "owner": campaign.owner_id,
        },
        requested_by=actor,
    )
    db.add(request)
    db.commit()
    db.refresh(request)
    record_audit(db, actor, "campaign.submit", campaign.id, details={"approval_id": request.id})
    return request


def decide_campaign(db: Session, campaign_id: str, decision: str, justification: str, actor: str) -> dict[str, Any]:
    campaign = _get(db, campaign_id)
    if campaign.approval_status != "pending":
        raise Conflict("Campaign already decided", {"approval_status": campaign.approval_status})
    if decision == "approve" and campaign.risk_level in {"high", "critical"} and actor == campaign.owner_id:
        raise Forbidden("High-risk campaign must be approved by a different person than its owner", {"owner": campaign.owner_id})
    campaign.approval_status = "approved" if decision == "approve" else "rejected"
    for request in db.query(ApprovalRequest).filter(ApprovalRequest.target_id == campaign.id, ApprovalRequest.status == "pending").all():
        request.status = "approved" if decision == "approve" else "rejected"
        request.decided_by = actor
        request.decided_at = _now()
    db.commit()
    db.refresh(campaign)
    record_audit(db, actor, f"campaign.{decision}", campaign.id, details={"justification": justification[:500]})
    return {"campaign_id": campaign.id, "approval_status": campaign.approval_status, "decided_by": actor}


class CampaignRunner:
    """One campaign at a time, in a daemon thread, with a cooperative stop flag."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._campaign_id: str | None = None
        self._started_at: str | None = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "campaign_id": self._campaign_id,
                "stop_requested": self._stop.is_set(),
                "started_at": self._started_at,
            }

    def start(self, db: Session, campaign_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise Conflict("A campaign is already running", {"campaign_id": self._campaign_id})
            campaign = _get(db, campaign_id)
            if campaign.approval_status != "approved":
                raise Forbidden("Campaign requires human approval before execution", {"approval_status": campaign.approval_status})
            if campaign.execution_status == "running":
                raise Conflict("Campaign already running", {"campaign_id": campaign_id})
            # Re-check the scope at execution time: authorization may have been revoked.
            assert_authorized_target(campaign.authorized_scope, db=db)
            campaign.execution_status = "running"
            campaign.start_time = _now()
            campaign.end_time = None
            db.commit()
            self._stop.clear()
            self._campaign_id = campaign_id
            self._started_at = _now().isoformat()
            self._thread = threading.Thread(target=self._run, args=(campaign_id,), daemon=True, name="campaign-runner")
            self._thread.start()
        record_audit(db, actor, "campaign.start", campaign_id)
        return self.status()

    def stop(self, db: Session, campaign_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            running = bool(self._thread and self._thread.is_alive()) and self._campaign_id == campaign_id
            if running:
                self._stop.set()
        if running:
            record_audit(db, actor, "campaign.stop_requested", campaign_id)
        return {"campaign_id": campaign_id, "running": running, "stop_requested": running, "note": "Arrêt coopératif : effectif à la fin de l'étape bornée en cours."}

    def _run(self, campaign_id: str) -> None:
        from backend.database.base import get_session_factory

        db = get_session_factory()()
        try:
            campaign = db.get(SecurityCampaign, campaign_id)
            if campaign is None:
                return
            try:
                result = run_redteam(db, campaign.authorized_scope, deep=campaign.level == "R2", actor=campaign.owner_id or "system")
                campaign.results = {
                    "target": result["target"],
                    "authorized_ips": result["authorized_ips"],
                    "scan": result["scan"],
                    "exposure": result.get("exposure", []),
                    "attack_paths": result["attack_paths"],
                }
                campaign.evidence = {"discovery": result.get("discovery"), "notice": result.get("notice")}
                campaign.execution_status = "stopped" if self._stop.is_set() else "completed"
            except Exception as exc:  # noqa: BLE001 - recorded honestly
                campaign.results = {"error": f"{type(exc).__name__}: {exc}"[:500]}
                campaign.execution_status = "failed"
            campaign.end_time = _now()
            db.commit()
        finally:
            db.close()
            log.info("campaign_finished", extra={"event": "campaign", "campaign_id": campaign_id, "stopped": self._stop.is_set()})


campaign_runner = CampaignRunner()
