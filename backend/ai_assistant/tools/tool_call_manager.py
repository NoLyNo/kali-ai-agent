"""Tool Calling Manager: the only path from the assistant to a tool.

Every call is permission-checked, high-risk tools require an approved human
request, and the actual execution always goes through the controlled executor
(whitelist, argument validation, scope, limits, audit). No shell command is ever
accepted - only a tool id and its validated argument dict.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.tools.tool_permissions import approval_required, required_permission
from backend.core.errors import Forbidden
from backend.database.models import ApprovalRequest, User
from backend.security.audit import record_audit
from backend.security.rbac import has_permission
from backend.tools.manager import tool_manager
from backend.tools.registry import tool_registry


class ToolCallManager:
    def list_for(self, db: Session, user: User) -> list[dict[str, Any]]:
        catalog = tool_manager.catalog(db)
        out = []
        for tool in catalog["tools"]:
            permission = required_permission(tool["tool_id"], tool["category"])
            out.append(
                {
                    "tool_id": tool["tool_id"],
                    "team": tool["team"],
                    "category": tool["category"],
                    "risk_level": tool["risk_level"],
                    "available": tool["available"],
                    "enabled": tool["enabled"],
                    "required_permission": permission,
                    "permitted": has_permission(user, permission),
                    "approval_required": approval_required(tool["tool_id"]),
                }
            )
        return out

    def call(
        self,
        db: Session,
        tool_id: str,
        args: dict[str, Any],
        user: User,
        approval_id: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        spec = tool_registry.get(tool_id)  # whitelist enforced here
        permission = required_permission(tool_id, spec.category)
        if not has_permission(user, permission):
            record_audit(db, user.username, "assistant.tool_denied", tool_id, details={"permission": permission, "reason": reason[:200]})
            raise Forbidden(f"Permission '{permission}' requise pour l'outil {tool_id}", {"tool_id": tool_id, "permission": permission})

        used_approval = None
        if approval_required(tool_id):
            if not approval_id:
                raise Forbidden("Approbation humaine requise pour cet outil à risque", {"tool_id": tool_id})
            request = db.get(ApprovalRequest, approval_id)
            if request is None or request.status != "approved" or request.target_id != tool_id:
                raise Forbidden("Approbation invalide ou non approuvée pour cet outil", {"approval_id": approval_id, "tool_id": tool_id})
            used_approval = approval_id

        result = tool_registry.execute(tool_id, args, actor=user.username, db=db)

        # Tool Intelligence: interpret the real output and suggest alternatives when unavailable.
        parsed = result.parsed if isinstance(result.parsed, dict) else {}
        interpretation = {
            "parsed_keys": sorted(parsed.keys())[:20],
            "structured": bool(parsed),
            "summary": (result.stdout or "")[:200],
        }
        alternatives: list[str] = []
        if result.status == "unavailable":
            from backend.kali_tools.intelligence import compare_tools
            from backend.tools.manager import DEFAULT_METADATA, TOOL_METADATA

            capabilities = ({**DEFAULT_METADATA, **TOOL_METADATA.get(tool_id, {})}).get("capabilities") or []
            for capability in capabilities[:2]:
                comparison = compare_tools(db, capability)
                alternatives.extend(t["tool_id"] for t in comparison["tools"] if t["available"] and t["tool_id"] != tool_id)
            alternatives = sorted(set(alternatives))[:3]

        record_audit(
            db,
            user.username,
            "assistant.tool_call",
            tool_id,
            details={"status": result.status, "approval_id": used_approval, "permission": permission, "reason": reason[:200]},
        )
        return {
            "tool_id": tool_id,
            "status": result.status,
            "error": result.error or None,
            "parsed": result.parsed,
            "command_display": result.command_display,
            "permission": permission,
            "approval_id": used_approval,
            "interpretation": interpretation,
            "alternatives": alternatives,
        }


tool_call_manager = ToolCallManager()
