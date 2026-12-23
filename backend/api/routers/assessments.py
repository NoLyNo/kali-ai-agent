"""Red / Blue / Purple Team assessment endpoints plus the platform self-audit."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.assessments.blueteam import compute_baseline, run_capture, run_lynis
from backend.assessments.platform_audit import run_platform_audit
from backend.assessments.purple import evaluate_purple
from backend.assessments.redteam import run_redteam
from backend.database.base import get_db
from backend.database.models import AttackPath, User
from backend.database.repository import list_all
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["assessments"])


class RedTeamRequest(BaseModel):
    target: str = Field(min_length=3, max_length=64)
    deep: bool = False


class CaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=64)
    capture_filter: str = Field(default="arp", max_length=32)
    count: int = Field(default=30, ge=1, le=500)
    duration: int = Field(default=10, ge=1, le=60)


# ── Phase 1 ──
@router.get("/platform/security-audit")
def platform_security_audit(
    _: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    return run_platform_audit(db)


# ── Phase 2 ──
@router.post("/redteam/run")
def redteam_run(
    body: RedTeamRequest,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    return run_redteam(db, body.target, deep=body.deep, actor=actor.username)


@router.post("/web/assess")
def web_assess(
    body: RedTeamRequest,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    from backend.assessments.redteam import assess_web

    return assess_web(db, body.target, actor=actor.username)


@router.get("/redteam/attack-paths")
def attack_paths(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.knowledge.mitre import lookup

    paths = list_all(db, AttackPath, limit=limit)
    out = []
    for path in paths:
        technique = lookup(path.technique)
        out.append(
            {
                "id": path.id,
                "host_id": path.host_id,
                "title": path.title,
                "description": path.description,
                "technique": path.technique,
                "technique_name": technique["name"] if technique else None,
                "detection_expected": path.detection_expected,
                "purple_result": path.purple_result,
                "hypothesis": path.hypothesis,
                "evidence": path.evidence,
                "created_at": path.created_at,
            }
        )
    return out


# ── Phase 3 ──
@router.post("/blueteam/baseline")
def blueteam_baseline(
    actor: User = Depends(require_permission("monitor")),
    db: Session = Depends(get_db),
):
    return compute_baseline(db, actor=actor.username)


@router.get("/blueteam/interfaces")
def blueteam_interfaces(_: User = Depends(require_permission("read"))):
    from backend.assessments.blueteam import CAPTURE_FILTERS, _interfaces

    return {"interfaces": _interfaces(), "capture_filters": sorted(CAPTURE_FILTERS)}


@router.post("/blueteam/capture")
def blueteam_capture(
    body: CaptureRequest,
    actor: User = Depends(require_permission("monitor")),
    db: Session = Depends(get_db),
):
    return run_capture(
        db,
        interface=body.interface,
        capture_filter=body.capture_filter,
        count=body.count,
        duration=body.duration,
        actor=actor.username,
    )


@router.post("/blueteam/lynis")
def blueteam_lynis(
    actor: User = Depends(require_permission("monitor")),
    db: Session = Depends(get_db),
):
    return run_lynis(db, actor=actor.username)


# ── Phase 4 ──
@router.post("/purple/evaluate")
def purple_evaluate(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    return evaluate_purple(db, actor=actor.username)


@router.get("/purple/metrics")
def purple_metrics_endpoint(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.assessments.purple_metrics import purple_metrics

    return purple_metrics(db)
