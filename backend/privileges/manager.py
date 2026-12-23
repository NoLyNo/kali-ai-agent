"""Privilege Manager: decides whether an operation needs elevated rights.

Fundamental boundaries:
- The web interface NEVER receives, displays or stores a sudo password.
- Authentication happens only in a trusted local system component (polkit)
  or a local interactive terminal (PTY) - never through an ordinary web form.
- This manager records DECISIONS and session METADATA; the "granted" state can
  only be written by a local helper, never by the web API.
"""

from __future__ import annotations

import os
import shutil
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts.authorization import AuthorizationRequest
from backend.database.models import PrivilegeRequest, PrivilegeSession, User
from backend.security.audit import record_audit
from backend.security.authorization import authorization_engine, operation_fingerprint

SESSION_MINUTES = 15


def privilege_methods() -> list[dict[str, Any]]:
    """What is REAL on this host."""
    pkexec = shutil.which("pkexec")
    return [
        {
            "method": "polkit",
            "available": pkexec is not None,
            "reason": "pkexec présent : dialogue système local possible" if pkexec else "pkexec absent : aucun dialogue graphique d'authentification sur cet hôte",
            "web_can_authenticate": False,
        },
        {
            "method": "terminal",
            "available": False,
            "reason": "Terminal PTY local requis : jamais exposé via l'API web (un terminal affiché dans un navigateur n'est pas un terminal local de confiance).",
            "web_can_authenticate": False,
        },
    ]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _active_sessions(db: Session, username: str) -> list[PrivilegeSession]:
    rows = db.query(PrivilegeSession).filter(PrivilegeSession.username == username, PrivilegeSession.revoked.is_(False)).all()
    active = []
    for row in rows:
        expires = row.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires and expires > _now():
            active.append(row)
    return active


class PrivilegeManager:
    def status(self, db: Session, user: User) -> dict[str, Any]:
        methods = privilege_methods()
        sessions = _active_sessions(db, user.username)
        pending = db.query(PrivilegeRequest).filter(PrivilegeRequest.username == user.username, PrivilegeRequest.status == "awaiting_local_auth").count()
        return {
            "username": user.username,
            "role": user.role,
            "methods": methods,
            "active_sessions": [
                {"id": s.id, "method": s.method, "scope": s.scope, "expires_at": s.expires_at, "granted_by": s.granted_by}
                for s in sessions
            ],
            "pending_requests": pending,
            "web_authentication_possible": False,
            "note": "Aucun mot de passe sudo n'est jamais transmis, affiché ni stocké. L'authentification se fait localement (polkit) ou dans un terminal local.",
        }

    def request(
        self,
        db: Session,
        *,
        user: User,
        operation: str,
        tool_id: str | None,
        target: str | None,
        mission_id: str | None,
        approval_id: str | None,
        justification: str,
    ) -> dict[str, Any]:
        decision = authorization_engine.authorize(
            db,
            user=user,
            request=AuthorizationRequest(operation=operation, tool_id=tool_id, target=target, mission_id=mission_id, approval_id=approval_id),
        )
        fingerprint = operation_fingerprint(operation, tool_id, target, {}, mission_id)

        tool = None
        if tool_id:
            from backend.tools.registry import tool_registry

            tool = tool_registry.get(tool_id)
        requires_privilege = bool((tool and tool.requires_root)) or operation in {
            "restore_config",
            "firewall_change",
            "service_restart",
            "apply_patch",
            "active_validation",
        }

        methods = privilege_methods()
        polkit = next(m for m in methods if m["method"] == "polkit")
        if not decision.allowed:
            status = "denied"
            method = "none"
            reason = decision.reason
        elif not requires_privilege:
            status = "no_privilege_needed"
            method = "none"
            reason = "Opération autorisée sans privilège supplémentaire"
        elif polkit["available"]:
            status = "awaiting_local_auth"
            method = "polkit"
            reason = "Authentification requise via le dialogue système local (polkit) sur la machine de la plateforme - le web ne la réalise jamais."
        else:
            status = "denied"
            method = "none"
            reason = "Aucune méthode d'authentification privilégiée disponible sur cet hôte (polkit absent, terminal local requis)."

        row = PrivilegeRequest(
            username=user.username,
            operation=operation,
            tool_id=tool_id,
            category=decision.category,
            required_permission=decision.required_permission,
            approval_id=approval_id,
            method=method,
            status=status,
            reason=reason[:2000],
            justification=justification[:500],
            fingerprint=fingerprint,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        record_audit(db, user.username, "privilege.request", row.id, details={"operation": operation, "category": decision.category, "status": status, "method": method})
        return {
            "request_id": row.id,
            "authorization": decision.model_dump(),
            "requires_privilege": requires_privilege,
            "method": method,
            "status": status,
            "reason": reason,
            "available_methods": methods,
            "next_step": (
                "Une authentification locale (polkit ou terminal) est nécessaire sur la machine de la plateforme ; aucune session n'est accordée par l'API web."
                if status == "awaiting_local_auth"
                else "Aucune action d'authentification possible depuis le web."
            ),
        }

    def revoke(self, db: Session, session_id: str, actor: User) -> dict[str, Any]:
        session = db.get(PrivilegeSession, session_id)
        if session is None:
            from backend.core.errors import NotFound

            raise NotFound("Privilege session not found", {"session_id": session_id})
        session.revoked = True
        db.commit()
        record_audit(db, actor.username, "privilege.revoke", session_id, details={"username": session.username})
        return {"session_id": session_id, "revoked": True}

    def history(self, db: Session, limit: int = 50) -> dict[str, Any]:
        requests = db.query(PrivilegeRequest).order_by(PrivilegeRequest.created_at.desc()).limit(min(max(1, limit), 200)).all()
        sessions = db.query(PrivilegeSession).order_by(PrivilegeSession.created_at.desc()).limit(min(max(1, limit), 200)).all()
        return {
            "requests": [
                {"id": r.id, "username": r.username, "operation": r.operation, "tool_id": r.tool_id, "category": r.category, "method": r.method, "status": r.status, "reason": r.reason, "created_at": r.created_at}
                for r in requests
            ],
            "sessions": [
                {"id": s.id, "username": s.username, "method": s.method, "scope": s.scope, "granted_at": s.granted_at, "expires_at": s.expires_at, "revoked": s.revoked, "granted_by": s.granted_by}
                for s in sessions
            ],
            "note": "Historique de métadonnées : aucun secret, aucun jeton, aucune clé.",
        }

    def sudoers_recommendation(self) -> dict[str, Any]:
        return {
            "applied": False,
            "principle": "Moindre privilège : un helper dédié à opérations structurées plutôt que sudo sur des outils avec arguments arbitraires.",
            "recommended_helper": "/usr/local/sbin/kali-ai-exec <tool-id> <json-args-file>",
            "example_sudoers": "# À valider par l'administrateur - JAMAIS appliqué automatiquement\nkali ALL=(root) NOPASSWD: /usr/local/sbin/kali-ai-exec",
            "forbidden_examples": [
                "kali ALL=(root) NOPASSWD: ALL",
                "kali ALL=(root) NOPASSWD: /usr/bin/nmap",
                "kali ALL=(root) NOPASSWD: /bin/bash",
            ],
            "explanation": "Autoriser directement un outil avec NOPASSWD permet d'exécuter cet outil avec des arguments arbitraires en root. Le helper valide l'identifiant d'outil et les arguments structurés avant d'exécuter, et journalise chaque appel.",
        }


privilege_manager = PrivilegeManager()
