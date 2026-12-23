"""Configuration backups, diffs, human approvals and approved restore staging."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import ApprovalDecision, BackupRequest, RestoreRequest, VerifyRestoreRequest
from backend.backups.diff import explain_anomalies
from backend.backups.service import BackupService
from backend.backups.versions import host_versions, verify_backup_integrity, verify_restore
from backend.core.errors import Forbidden, NotFound
from backend.database.base import get_db
from backend.database.models import ApprovalRequest, ConfigBackup, ConfigDiff, Host, User
from backend.database.repository import get_or_404, list_all
from backend.security.audit import record_audit
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["backups"])


@router.get("/backups")
def get_backups(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = db.query(ConfigBackup, Host.ip).outerjoin(Host, ConfigBackup.host_id == Host.id).order_by(ConfigBackup.created_at.desc()).limit(limit).offset(offset).all()
    return [
        {
            "id": b.id,
            "host_id": b.host_id,
            "ip": ip,
            "vendor_adapter": b.vendor_adapter,
            "protocol": b.protocol,
            "config_type": b.config_type,
            "status": b.status,
            "error": b.error,
            "byte_size": b.byte_size,
            "sha256": b.sha256,
            "collected_by": b.collected_by,
            "created_at": b.created_at,
        }
        for b, ip in rows
    ]


@router.post("/backups")
def collect_backup(
    body: BackupRequest,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    return BackupService().collect(
        db,
        host_id=body.host_id,
        vendor=body.vendor,
        protocol=body.protocol,
        username=body.username or "admin",
        config_type=body.config_type,
        filename=body.filename,
        actor=actor.username,
    )


@router.get("/backups/hosts/{host_id}/versions")
def get_versions(
    host_id: str,
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return host_versions(db, host_id, limit=limit)


@router.get("/backups/{backup_id}/integrity")
def get_integrity(
    backup_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Decrypt and prove the SHA-256 of a stored backup."""
    return verify_backup_integrity(db, backup_id)


@router.post("/backups/{backup_id}/verify-restore")
def post_verify_restore(
    backup_id: str,
    body: VerifyRestoreRequest,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    """Check the prepared restore file, then optionally re-collect over SSH."""
    return verify_restore(db, backup_id, body.approval_id, body.username, body.port, actor.username)


@router.get("/backups/{backup_id}/diff")
def get_backup_diff(
    backup_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    backup = get_or_404(db, ConfigBackup, backup_id)
    diffs = db.query(ConfigDiff).filter(ConfigDiff.backup_id == backup.id).all()
    all_anomalies = [a for d in diffs for a in (d.anomalies or [])]
    return {
        "backup_id": backup.id,
        "sha256": backup.sha256,
        "explanations": explain_anomalies(all_anomalies),
        "diffs": [
            {
                "id": d.id,
                "previous_backup_id": d.previous_backup_id,
                "unified_diff": d.unified_diff,
                "added_lines": d.added_lines,
                "removed_lines": d.removed_lines,
                "anomalies": d.anomalies,
                "created_at": d.created_at,
            }
            for d in diffs
        ],
    }


@router.post("/backups/{backup_id}/restore")
def request_restore(
    backup_id: str,
    body: RestoreRequest,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    req = BackupService().request_restore(db, backup_id, body.justification, actor.username)
    return {"approval_id": req.id, "status": req.status, "action_type": req.action_type}


@router.get("/approvals")
def get_approvals(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, ApprovalRequest, limit=limit)


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecision,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    req = get_or_404(db, ApprovalRequest, approval_id)
    if req.status != "pending":
        raise Forbidden("Approval already decided", {"status": req.status})
    req.status = "approved" if body.decision == "approve" else "rejected"
    req.decided_by = actor.username
    req.decided_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(req)
    record_audit(db, actor.username, f"approval.{body.decision}", req.id, details={"justification": body.justification})
    out = {"id": req.id, "status": req.status, "decided_by": req.decided_by}
    if req.status == "approved" and req.action_type == "restore_config":
        out["restore"] = BackupService().prepare_restore(db, req.id, actor.username)
    if req.target_type == "mission":
        from backend.contracts import MissionStatus
        from backend.database.models import Mission
        from backend.orchestration.task_manager import task_manager

        mission = db.get(Mission, req.target_id)
        if mission is not None and mission.status == MissionStatus.WAITING_APPROVAL.value:
            if req.status == "approved":
                task_manager.transition_mission(db, mission, MissionStatus.READY, note=f"approuvée par {actor.username}")
            else:
                task_manager.transition_mission(db, mission, MissionStatus.CANCELLED, note=f"refusée par {actor.username}")
        out["mission"] = {"id": mission.id, "status": mission.status} if mission is not None else None
    return out
