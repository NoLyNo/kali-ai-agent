"""HTML/PDF report generation and download."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.api.schemas import ReportCreate
from backend.core.errors import Forbidden, NotFound
from backend.database.base import get_db
from backend.database.models import Report, User
from backend.database.repository import get_or_404, list_all
from backend.reporting.generator import generate_report
from backend.security.audit import record_audit
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


@router.get("")
def get_reports(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, Report, limit=limit)


@router.post("")
def create_report(
    body: ReportCreate,
    actor: User = Depends(require_permission("report")),
    db: Session = Depends(get_db),
):
    result = generate_report(db, title=body.title, report_type=body.report_type, fmt=body.format, actor=actor.username)
    record_audit(db, actor.username, "report.generate", result["id"], details={"format": body.format})
    return result


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    report = get_or_404(db, Report, report_id)
    from pathlib import Path

    path = Path(report.file_path)
    if not path.is_file():
        raise NotFound("Report file missing", {"report_id": report_id})
    # Prevent path traversal from a tampered DB row
    from backend.core.config import REPORT_DIR

    if not path.resolve().is_relative_to(REPORT_DIR.resolve()):
        raise Forbidden("Report path outside reports directory")
    media_type = "application/pdf" if report.format == "pdf" else "text/html; charset=utf-8"
    return FileResponse(str(path), media_type=media_type, filename=f"kali_audit_{report.id}.{report.format}")
