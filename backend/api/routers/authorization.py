"""Authorization decisions API (A/B/C/D) - evaluation only, nothing is executed."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.contracts.authorization import AuthorizationRequest
from backend.database.base import get_db
from backend.database.models import User
from backend.security.authorization import authorization_engine
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/authorization", tags=["authorization"])


@router.post("/evaluate")
def evaluate_authorization(
    body: AuthorizationRequest,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Classify and decide for the CURRENT user: nothing runs, the decision is explained."""
    return authorization_engine.authorize(db, user=actor, request=body)
