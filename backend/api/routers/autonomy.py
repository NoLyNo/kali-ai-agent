"""Autonomous audit loop: start, live status and a real stop control."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.autonomy.engine import autonomy_engine
from backend.database.models import User
from backend.security.audit import record_audit
from backend.database.base import get_db
from backend.security.rbac import require_permission
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/v1/autonomy", tags=["autonomy"])


class AutonomyStart(BaseModel):
    target: str = Field(min_length=3, max_length=64, description="Single authorized IP or CIDR")
    interval_seconds: int = Field(default=30, ge=10, le=3600)
    max_cycles: int = Field(default=1, ge=1, le=20)


@router.get("/status")
def autonomy_status(_: User = Depends(require_permission("read"))):
    return autonomy_engine.status()


@router.post("/start")
def autonomy_start(
    body: AutonomyStart,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    status = autonomy_engine.start(body.target, body.interval_seconds, body.max_cycles, actor=actor.username)
    record_audit(db, actor.username, "autonomy.start", details={"target": body.target, "interval": body.interval_seconds, "max_cycles": body.max_cycles})
    return status


@router.post("/stop")
def autonomy_stop(
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    out = autonomy_engine.stop(actor=actor.username)
    record_audit(db, actor.username, "autonomy.stop", details={"running": out["running"]})
    return out
