"""Secure Execution Engine: the mandatory gate between a mission task and any agent.

Pipeline (each step is recorded in the decision):
    Agent Request -> Policy Engine -> Scope Validation -> Permission Validation
    -> Approval Engine -> Execution (agent orchestrator -> controlled executor) -> Audit

The controlled tool executor remains the ultimate control: even an authorized
task can only run whitelisted tools with validated arguments.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import ApprovalRequest, MissionTask, User

TARGET_KEYS = ("target", "host", "ip", "endpoint")
IP_LIKE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$")


def _deny(reason: str, checks: list[dict[str, Any]], waiting_approval: bool = False) -> dict[str, Any]:
    return {"allowed": False, "reason": reason, "checks": checks, "waiting_approval": waiting_approval}


class SecureExecutionEngine:
    def authorize_task(self, db: Session, task: MissionTask, actor: str) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []

        # 1. Policy engine: agent/action whitelist.
        from backend.agents.orchestrator import AUTHORIZED_AGENT_ACTIONS

        allowed_actions = AUTHORIZED_AGENT_ACTIONS.get(task.agent_id, ())
        if task.task_type not in allowed_actions:
            checks.append({"check": "policy_whitelist", "ok": False, "detail": f"{task.agent_id}.{task.task_type} non autorisé"})
            return _deny("Action non autorisée par la politique", checks)
        checks.append({"check": "policy_whitelist", "ok": True, "detail": f"{task.agent_id}.{task.task_type}"})

        # 2. Scope validation (server-side, before anything runs).
        target = next((str(task.task_input.get(k)) for k in TARGET_KEYS if task.task_input.get(k)), None)
        network_target = target.split(":")[0] if target else None
        if network_target and IP_LIKE.match(network_target):
            try:
                from backend.security.policy import PolicyGuard

                PolicyGuard().assert_target_authorized(network_target, db=db)
                checks.append({"check": "scope", "ok": True, "detail": network_target})
            except Exception as exc:  # noqa: BLE001 - PolicyDenied or invalid target
                detail = getattr(exc, "message", str(exc))
                checks.append({"check": "scope", "ok": False, "detail": detail})
                return _deny(f"Cible refusée par le périmètre autorisé : {detail}", checks)
        else:
            checks.append({"check": "scope", "ok": True, "detail": "aucune cible réseau dans la tâche"})

        # 3. Permission validation (RBAC of the acting user).
        from backend.agents.registry import load_agent
        from backend.security.rbac import has_permission

        user = db.query(User).filter(User.username == actor).first()
        if user is None:
            checks.append({"check": "permission", "ok": False, "detail": f"acteur inconnu : {actor}"})
            return _deny("Acteur inconnu", checks)
        try:
            required = load_agent(task.agent_id).required_permission
        except Exception as exc:  # noqa: BLE001
            checks.append({"check": "permission", "ok": False, "detail": f"agent non chargeable : {exc}"})
            return _deny("Agent indisponible", checks)
        if not has_permission(user, required):
            checks.append({"check": "permission", "ok": False, "detail": f"{actor} n'a pas la permission '{required}'"})
            return _deny(f"Permission '{required}' requise", checks)
        checks.append({"check": "permission", "ok": True, "detail": f"{actor} → {required}"})

        # 4. Approval engine: a task linked to an approval cannot run before it is approved.
        if task.approval_id:
            request = db.get(ApprovalRequest, task.approval_id)
            if request is None:
                checks.append({"check": "approval", "ok": False, "detail": "demande introuvable"})
                return _deny("Approbation introuvable", checks)
            if request.status != "approved":
                checks.append({"check": "approval", "ok": False, "detail": f"statut {request.status}"})
                return _deny(f"Approbation requise ({request.status})", checks, waiting_approval=True)
            checks.append({"check": "approval", "ok": True, "detail": f"approuvée par {request.decided_by or 'n/a'}"})
        else:
            checks.append({"check": "approval", "ok": True, "detail": "non requise pour cette tâche"})

        return {"allowed": True, "reason": "toutes les vérifications sont passées", "checks": checks, "waiting_approval": False}

    def execute_authorized_task(self, db: Session, task: MissionTask, actor: str) -> dict[str, Any]:
        """Run an already-authorized task through the agent orchestrator."""
        from backend.agents.orchestrator import orchestrator
        from backend.orchestration.task_manager import task_manager

        try:
            out = orchestrator.dispatch(db, task.agent_id, task.task_type, task.task_input or {}, actor=actor)
        except Exception as exc:  # noqa: BLE001 - recorded on the task
            task_manager.fail_task(db, task, f"{type(exc).__name__}: {exc}")
            return {"task_id": task.id, "agent": task.agent_id, "status": "error", "error": str(exc)[:300]}

        if out["status"] != "ok":
            task_manager.fail_task(db, task, out.get("error") or out["status"])
            return {"task_id": task.id, "agent": task.agent_id, "status": "failed", "error": (out.get("error") or "")[:300]}

        data = out.get("data")
        if not isinstance(data, dict):
            task_manager.fail_task(db, task, "Résultat non structuré (dict attendu)")
            return {"task_id": task.id, "agent": task.agent_id, "status": "invalid", "error": "Résultat non structuré"}

        task_manager.complete_task(db, task, {"data": data, "run_id": out["run_id"], "trace_id": out["trace_id"]})
        return {"task_id": task.id, "agent": task.agent_id, "status": "ok"}


secure_execution_engine = SecureExecutionEngine()
