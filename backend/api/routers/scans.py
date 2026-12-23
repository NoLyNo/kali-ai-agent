"""Controlled discovery and port/service scan endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import DiscoverRequest, ScanRequest
from backend.core.errors import ValidationError
from backend.database.base import get_db
from backend.database.models import ScanResult, User
from backend.database.repository import list_all
from backend.scanners.discovery import DiscoveryEngine
from backend.scanners.scanner import ScannerEngine
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


@router.post("/discover")
def discover(
    body: DiscoverRequest,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    tool = None if body.tool in ("auto", "") else body.tool
    return DiscoveryEngine().discover(db, target=body.target, tool=tool, actor=actor.username)


@router.post("/scan")
def scan(
    body: ScanRequest,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    if body.tool not in ("auto", "nmap"):
        raise ValidationError("Scan tool must be 'auto' or 'nmap'", {"tool": body.tool})
    return ScannerEngine().scan(
        db,
        target=body.target,
        ports=body.ports,
        tool=body.tool,
        version_detection=body.service_detection,
        actor=actor.username,
    )


@router.get("")
def get_scans(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, ScanResult, limit=limit, offset=offset)
