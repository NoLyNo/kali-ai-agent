"""Privilege Center API: methods availability, decisions, session metadata, history."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import User
from backend.privileges.manager import privilege_manager, privilege_methods
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/privileges", tags=["privileges"])


class PrivilegeRequestBody(BaseModel):
    operation: str = Field(min_length=2, max_length=64)
    tool_id: str | None = Field(default=None, max_length=64)
    target: str | None = Field(default=None, max_length=64)
    mission_id: str | None = Field(default=None, max_length=64)
    approval_id: str | None = Field(default=None, max_length=32)
    justification: str = Field(min_length=3, max_length=500)


@router.get("/status")
def status(
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return privilege_manager.status(db, actor)


@router.get("/methods")
def methods(_: User = Depends(require_permission("read"))):
    return {"methods": privilege_methods(), "note": "Aucune méthode d'authentification privilégiée n'est exposée via le web."}


@router.post("/request")
def request_privilege(
    body: PrivilegeRequestBody,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Decide whether privileges are needed. Never authenticates, never grants."""
    return privilege_manager.request(
        db,
        user=actor,
        operation=body.operation,
        tool_id=body.tool_id,
        target=body.target,
        mission_id=body.mission_id,
        approval_id=body.approval_id,
        justification=body.justification,
    )


@router.post("/revoke/{session_id}")
def revoke(
    session_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    return privilege_manager.revoke(db, session_id, actor)


@router.get("/history")
def history(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return privilege_manager.history(db, limit)


@router.get("/sudoers-recommendation")
def sudoers_recommendation(_: User = Depends(require_permission("configure"))):
    return privilege_manager.sudoers_recommendation()
