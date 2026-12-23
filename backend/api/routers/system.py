"""Health, policy status and Kali tool availability."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.core.config import get_settings
from backend.database.models import User
from backend.security.rbac import require_permission
from backend.security.policy import policy_guard
from backend.tools.registry import tool_registry

router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/health")
def health():
    return {
        "status": "ok",
        "app": get_settings().app_name,
        "environment": get_settings().environment,
        "mode": policy_guard.mode,
    }


# Root-level alias for external probes / container healthchecks.
root_router = APIRouter(tags=["system"])


@root_router.get("/health")
def root_health():
    return {"status": "ok", "app": get_settings().app_name, "mode": policy_guard.mode}


@router.get("/system/tools")
def tools_status(_: User = Depends(require_permission("read"))):
    return {"tools": tool_registry.status()}


@router.get("/system/mode")
def mode_status(_: User = Depends(require_permission("read"))):
    return policy_guard.status()
