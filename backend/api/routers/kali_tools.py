"""Kali Tools Center API: catalog with health, health checks and history.

It is a view over the existing Tool Manager - no duplicate registry.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.base import get_db
from backend.database.models import User
from backend.kali_tools.health import catalog_with_health, health_history, run_all_health_checks, run_health_check
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/kali-tools", tags=["kali-tools"])


@router.get("")
def list_tools(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return catalog_with_health(db)


@router.post("/health-check-all")
def check_all_tools(
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    """Non-intrusive availability checks on every whitelisted tool."""
    return run_all_health_checks(db, actor.username)


class ConflictRequest(BaseModel):
    tool_ids: list[str] = Field(min_length=1, max_length=8)


@router.get("/intelligence/compare")
def intelligence_compare(
    capability: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.kali_tools.intelligence import compare_tools

    return compare_tools(db, capability)


@router.get("/intelligence/select")
def intelligence_select(
    capability: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.kali_tools.intelligence import select_tool

    return select_tool(db, capability)


@router.get("/intelligence/estimate")
def intelligence_estimate(
    tool_id: str,
    target_count: int = 1,
    _: User = Depends(require_permission("read")),
):
    from backend.kali_tools.intelligence import estimate_resources

    return estimate_resources(tool_id, target_count)


@router.post("/intelligence/conflicts")
def intelligence_conflicts(
    body: ConflictRequest,
    _: User = Depends(require_permission("read")),
):
    from backend.kali_tools.intelligence import detect_conflicts

    return detect_conflicts(body.tool_ids)


@router.get("/{tool_id}")
def get_tool(
    tool_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    catalog = catalog_with_health(db)
    fiche = next((t for t in catalog["tools"] if t["tool_id"] == tool_id), None)
    if fiche is None:
        raise NotFound("Tool not found", {"tool_id": tool_id})
    return {**fiche, "health_history": health_history(db, tool_id)["checks"]}


@router.post("/{tool_id}/health-check")
def check_tool(
    tool_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    return run_health_check(db, tool_id, actor.username)


@router.get("/{tool_id}/compatibility")
def tool_compatibility(
    tool_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.kali_tools.compatibility import check_compatibility

    return check_compatibility(db, tool_id)


@router.get("/{tool_id}/health")
def tool_health(
    tool_id: str,
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return health_history(db, tool_id, limit)
