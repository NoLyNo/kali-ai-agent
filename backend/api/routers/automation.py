"""Automation Center: scheduled jobs, dry-run and controlled execution."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.automation.jobs import ACTION_TYPES, MAX_INTERVAL_MINUTES, MIN_INTERVAL_MINUTES, dry_run, execute_job, validate_job
from backend.automation.scheduler import automation_scheduler
from backend.core.errors import Conflict, NotFound
from backend.database.base import get_db
from backend.database.models import ScheduledJob, User
from backend.database.repository import get_or_404, list_all
from backend.security.audit import record_audit
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/automation", tags=["automation"])


class JobCreate(BaseModel):
    name: str = Field(min_length=3, max_length=128)
    action_type: str = Field(max_length=32)
    target: str | None = Field(default=None, max_length=64)
    interval_minutes: int = Field(default=60, ge=MIN_INTERVAL_MINUTES, le=MAX_INTERVAL_MINUTES)
    max_runs: int | None = Field(default=None, ge=1, le=10000)
    priority: str = Field(default="NORMAL", pattern=r"^(LOW|NORMAL|HIGH|CRITICAL)$")
    depends_on: list[str] = Field(default_factory=list, max_length=16)
    mode: str = Field(default="recurring", pattern=r"^(now|later|scheduled|recurring|event)$")
    run_at: datetime | None = None
    retry_policy: dict = Field(default_factory=dict)


class JobUpdate(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=MIN_INTERVAL_MINUTES, le=MAX_INTERVAL_MINUTES)


@router.get("/status")
def scheduler_status(_: User = Depends(require_permission("read"))):
    return automation_scheduler.status()


@router.get("/actions")
def automation_actions(_: User = Depends(require_permission("read"))):
    return {"actions": [{"key": key, **value} for key, value in ACTION_TYPES.items()], "min_interval_minutes": MIN_INTERVAL_MINUTES, "max_interval_minutes": MAX_INTERVAL_MINUTES}


@router.get("/jobs")
def list_jobs(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, ScheduledJob, limit=limit)


@router.post("/jobs", status_code=201)
def create_job(
    body: JobCreate,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    validate_job(body.action_type, body.target)
    if body.target:
        # Authorization is enforced at creation AND at execution time.
        from backend.network.ip_utils import assert_authorized_target

        assert_authorized_target(body.target, db=db)
    fingerprint = f"{body.action_type}:{body.target or ''}"
    duplicate = db.query(ScheduledJob).filter(ScheduledJob.enabled.is_(True), ScheduledJob.fingerprint == fingerprint).first()
    if duplicate is not None:
        raise Conflict("An enabled job already exists for this action and target", {"job_id": duplicate.id, "fingerprint": fingerprint})
    for dependency_id in body.depends_on:
        if db.get(ScheduledJob, dependency_id) is None:
            raise NotFound("Dependency job not found", {"job_id": dependency_id})

    now = datetime.now(timezone.utc)
    job = ScheduledJob(
        name=body.name,
        action_type=body.action_type,
        target=body.target,
        interval_minutes=body.interval_minutes,
        max_runs=body.max_runs,
        enabled=True,
        next_run_at=body.run_at if body.run_at and body.mode in {"later", "scheduled"} else now,
        run_at=body.run_at,
        mode=body.mode,
        priority=body.priority,
        depends_on=body.depends_on,
        retry_policy=body.retry_policy,
        fingerprint=fingerprint,
        created_by=actor.username,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    record_audit(db, actor.username, "automation.job_create", job.id, details={"action": body.action_type, "target": body.target, "interval": body.interval_minutes})
    return {"id": job.id, "name": job.name, "action_type": job.action_type, "target": job.target, "interval_minutes": job.interval_minutes, "enabled": job.enabled, "next_run_at": job.next_run_at}


@router.patch("/jobs/{job_id}")
def update_job(
    job_id: str,
    body: JobUpdate,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    if body.enabled is not None:
        job.enabled = body.enabled
        if body.enabled:
            job.next_run_at = datetime.now(timezone.utc)
    if body.interval_minutes is not None:
        job.interval_minutes = body.interval_minutes
    db.commit()
    db.refresh(job)
    record_audit(db, actor.username, "automation.job_update", job.id, details={"enabled": job.enabled, "interval": job.interval_minutes})
    return {"id": job.id, "enabled": job.enabled, "interval_minutes": job.interval_minutes, "next_run_at": job.next_run_at}


@router.delete("/jobs/{job_id}", status_code=204)
def delete_job(
    job_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    db.delete(job)
    db.commit()
    record_audit(db, actor.username, "automation.job_delete", job_id)


@router.post("/jobs/{job_id}/pause")
def pause_job(
    job_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    if not job.enabled:
        raise Conflict("Job is disabled", {"job_id": job_id})
    job.paused = True
    db.commit()
    record_audit(db, actor.username, "automation.job_pause", job_id)
    return {"id": job.id, "paused": job.paused}


@router.post("/jobs/{job_id}/resume")
def resume_job(
    job_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    job.paused = False
    job.next_run_at = datetime.now(timezone.utc)
    db.commit()
    record_audit(db, actor.username, "automation.job_resume", job_id)
    return {"id": job.id, "paused": job.paused, "next_run_at": job.next_run_at}


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    job.enabled = False
    job.paused = False
    job.last_status = "cancelled"
    db.commit()
    record_audit(db, actor.username, "automation.job_cancel", job_id)
    return {"id": job.id, "enabled": job.enabled, "status": job.last_status}


@router.post("/jobs/{job_id}/run")
def run_job_now(
    job_id: str,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    job = get_or_404(db, ScheduledJob, job_id)
    if not job.enabled:
        raise Conflict("Job is disabled", {"job_id": job_id})
    outcome = execute_job(db, job, actor=actor.username)
    record_audit(db, actor.username, "automation.job_run", job_id, details={"status": outcome["status"]})
    return outcome


@router.post("/jobs/{job_id}/dry-run")
def dry_run_job(
    job_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    job = db.get(ScheduledJob, job_id)
    if job is None:
        raise NotFound("Job not found", {"job_id": job_id})
    return dry_run(db, job)
