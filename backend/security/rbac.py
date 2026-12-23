"""Role-based access control matrix and FastAPI dependencies."""

from __future__ import annotations

from functools import wraps

from fastapi import Depends

from backend.core.errors import Forbidden
from backend.database.models import User
from backend.security.tokens import get_current_user

PERMISSIONS: dict[str, set[str]] = {
    "viewer": {"read"},
    "analyst": {"read", "scan", "analyze", "report"},
    "operator": {"read", "scan", "analyze", "report", "backup", "monitor", "discover"},
    "admin": {"read", "scan", "analyze", "report", "backup", "monitor", "discover", "manage_users", "manage_networks", "approve", "configure"},
}

ROLE_ORDER = {"viewer": 0, "analyst": 1, "operator": 2, "admin": 3}


def has_permission(user: User, permission: str) -> bool:
    if not user.is_active:
        return False
    return permission in PERMISSIONS.get(user.role, set())


def require_permission(permission: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user, permission):
            raise Forbidden(f"Permission '{permission}' required", {"role": user.role})
        return user

    return dependency


def require_role(min_role: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if ROLE_ORDER.get(user.role, -1) < ROLE_ORDER.get(min_role, 99):
            raise Forbidden(f"Role '{min_role}' or higher required", {"role": user.role})
        return user

    return dependency
