"""Map tool metadata (Tool Manager) to the RBAC permission required to call it."""

from __future__ import annotations

from backend.tools.manager import DEFAULT_METADATA, TOOL_METADATA

TEAM_PERMISSION = {"red": "scan", "blue": "monitor", "purple": "read", "core": "read"}


def _meta(tool_id: str) -> dict:
    return {**DEFAULT_METADATA, **TOOL_METADATA.get(tool_id, {})}


def required_permission(tool_id: str, category: str) -> str:
    if category == "config_write":
        return "configure"
    if category == "config_read":
        return "backup"
    if category == "active":
        return "scan"
    return TEAM_PERMISSION.get(_meta(tool_id)["team"], "read")


def approval_required(tool_id: str) -> bool:
    return _meta(tool_id)["risk"] in {"high", "critical"}
