"""Kali Tool Manager catalog, administrative enable/disable and Resource Manager."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import User
from backend.resources.manager import resource_manager
from backend.security.rbac import require_permission
from backend.tools.manager import tool_manager

router = APIRouter(prefix="/api/v1", tags=["tools"])


class ToolToggle(BaseModel):
    enabled: bool


@router.get("/tools/catalog")
def tool_catalog(_: User = Depends(require_permission("read")), db: Session = Depends(get_db)):
    return tool_manager.catalog(db)


@router.post("/tools/detect")
def detect_tools(
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    """Scan PATH for known Kali tools and merge with the whitelisted registry."""
    from backend.security.audit import record_audit
    from backend.tools.dynamic import detect_all

    result = detect_all(db)
    record_audit(db, actor.username, "tools.detect", details=result["counts"])
    return result


@router.get("/tools/detected")
def detected_tools(_: User = Depends(require_permission("read"))):
    from backend.tools.dynamic import last_detection

    return last_detection()


@router.patch("/tools/{tool_name}/enabled")
def set_tool_enabled(
    tool_name: str,
    body: ToolToggle,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    return tool_manager.set_enabled(tool_name, body.enabled, actor.username, db)


@router.get("/resources/status")
def resources_status(_: User = Depends(require_permission("read"))):
    return resource_manager.snapshot()
