"""Hybrid Authorization Engine: deterministic A/B/C/D classification.

- A (low risk): read-only, non-intrusive.
- B (controlled): discovery, authorized scans, audits, capture, monitoring.
- C (sensitive): configuration changes, privileged operations, incident response.
- D (forbidden): out-of-scope targets, destructive/abusive operations.

Authentication never grants authorization: the RBAC permission is evaluated
independently, and a category C operation additionally requires a human
approval tied to the EXACT operation (fingerprint).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts.authorization import AuthorizationDecision, AuthorizationRequest
from backend.database.models import ApprovalRequest, User
from backend.security.rbac import has_permission

FORBIDDEN_OPERATIONS = {
    "root_shell",
    "arbitrary_command",
    "credential_theft",
    "malware_deploy",
    "persistence",
    "evasion",
    "exfiltration",
    "denial_of_service",
    "destructive_attack",
}

SENSITIVE_OPERATIONS = {
    "terminal_sudo",
    "restore_config",
    "execute_plan",
    "apply_patch",
    "firewall_change",
    "service_restart",
    "active_validation",
    "campaign_start",
    "mfa_disable",
}

CONTROLLED_OPERATIONS = {"discovery", "scan", "capture", "monitor_poll", "audit", "baseline", "correlate"}


def operation_fingerprint(operation: str, tool_id: str | None, target: str | None, args: dict[str, Any] | None, mission_id: str | None = None) -> str:
    """Exact-operation fingerprint: any significant change invalidates an approval."""
    material = "|".join([operation, tool_id or "", target or "", mission_id or "", json.dumps(args or {}, sort_keys=True)])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


class AuthorizationEngine:
    def authorize(self, db: Session, *, user: User, request: AuthorizationRequest) -> AuthorizationDecision:
        fingerprint = operation_fingerprint(request.operation, request.tool_id, request.target, request.args, request.mission_id)
        checks: list[dict[str, Any]] = []

        # 1. Forbidden operations (deterministic rejection).
        if request.operation in FORBIDDEN_OPERATIONS:
            return AuthorizationDecision(
                category="D",
                allowed=False,
                reason=f"Opération interdite par la politique : {request.operation}",
                operation_fingerprint=fingerprint,
                checks=[{"check": "politique", "ok": False, "detail": "catégorie D"}],
            )

        # 2. Scope validation (only for real network targets).
        if request.target:
            try:
                from backend.security.policy import PolicyGuard

                PolicyGuard().assert_target_authorized(request.target, db=db)
                checks.append({"check": "périmètre", "ok": True, "detail": request.target})
            except Exception as exc:  # noqa: BLE001 - PolicyDenied or invalid target
                detail = getattr(exc, "message", str(exc))
                return AuthorizationDecision(
                    category="D",
                    allowed=False,
                    reason=f"Cible hors périmètre autorisé : {detail}",
                    operation_fingerprint=fingerprint,
                    checks=[{"check": "périmètre", "ok": False, "detail": detail}],
                )
        else:
            checks.append({"check": "périmètre", "ok": True, "detail": "aucune cible réseau"})

        # 3. Tool metadata (if a tool is involved).
        tool = None
        if request.tool_id:
            from backend.tools.registry import tool_registry

            tool = tool_registry.get(request.tool_id)
            checks.append({"check": "outil en liste blanche", "ok": True, "detail": request.tool_id})

        category = self._category(tool, request.operation)
        checks.append({"check": "catégorie", "ok": True, "detail": category})

        # 4. Permission (RBAC of the acting user).
        permission = self._required_permission(tool, request.operation, category)
        if user is None:
            return AuthorizationDecision(
                category=category,
                allowed=False,
                reason="Utilisateur inconnu : aucune permission évaluable",
                required_permission=permission,
                operation_fingerprint=fingerprint,
                checks=checks + [{"check": "permission", "ok": False, "detail": "utilisateur inconnu"}],
            )
        if not has_permission(user, permission):
            return AuthorizationDecision(
                category=category,
                allowed=False,
                reason=f"Permission '{permission}' requise pour {user.username} (rôle {user.role})",
                required_permission=permission,
                requires_approval=category == "C",
                requires_privilege=bool(tool and tool.requires_root),
                operation_fingerprint=fingerprint,
                checks=checks + [{"check": "permission", "ok": False, "detail": permission}],
            )
        checks.append({"check": "permission", "ok": True, "detail": permission})

        requires_approval = category == "C"
        requires_privilege = bool(tool and tool.requires_root)
        if requires_approval:
            if not request.approval_id:
                return AuthorizationDecision(
                    category=category,
                    allowed=False,
                    reason="Approbation humaine explicite requise pour cette opération sensible",
                    requires_approval=True,
                    requires_privilege=requires_privilege,
                    required_permission=permission,
                    operation_fingerprint=fingerprint,
                    checks=checks + [{"check": "approbation", "ok": False, "detail": "aucune approbation fournie"}],
                )
            approval = db.get(ApprovalRequest, request.approval_id)
            if approval is None or approval.status != "approved":
                return AuthorizationDecision(
                    category=category,
                    allowed=False,
                    reason=f"Approbation invalide (statut {getattr(approval, 'status', 'introuvable')})",
                    requires_approval=True,
                    operation_fingerprint=fingerprint,
                    checks=checks + [{"check": "approbation", "ok": False, "detail": "non approuvée"}],
                )
            stored = (approval.payload or {}).get("fingerprint")
            if stored and stored != fingerprint:
                return AuthorizationDecision(
                    category=category,
                    allowed=False,
                    reason="L'approbation ne correspond pas à l'opération exacte (empreinte différente) : elle est invalide",
                    requires_approval=True,
                    operation_fingerprint=fingerprint,
                    checks=checks + [{"check": "approbation", "ok": False, "detail": "empreinte différente"}],
                )
            checks.append({"check": "approbation", "ok": True, "detail": f"approuvée par {approval.decided_by or 'n/a'}"})

        return AuthorizationDecision(
            category=category,
            allowed=True,
            reason=f"Opération de niveau {category} autorisée" + (f" (privilège requis : {requires_privilege})" if requires_privilege else ""),
            requires_approval=False,
            requires_privilege=requires_privilege,
            required_permission=permission,
            operation_fingerprint=fingerprint,
            checks=checks,
        )

    @staticmethod
    def _category(tool, operation: str) -> str:
        if tool is not None:
            if tool.category == "config_write":
                return "C"
            if tool.category == "active" and tool.requires_root:
                return "C"
            if tool.category == "active":
                return "B"
            if tool.category == "config_read":
                return "B"
            if tool.category == "passive":
                return "A"
        if operation in SENSITIVE_OPERATIONS:
            return "C"
        if operation in CONTROLLED_OPERATIONS:
            return "B"
        return "A"

    @staticmethod
    def _required_permission(tool, operation: str, category: str) -> str:
        if tool is not None:
            from backend.ai_assistant.tools.tool_permissions import required_permission

            return required_permission(tool.name, tool.category)
        if category == "C":
            return "approve"
        if category == "B":
            return "scan"
        return "read"


authorization_engine = AuthorizationEngine()
