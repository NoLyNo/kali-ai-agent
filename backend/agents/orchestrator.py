"""Central orchestrator: policy-checked task dispatch, traceability, agent messaging."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, AgentResult
from backend.agents.registry import load_agent
from backend.core.events import event_bus
from backend.core.logging import get_logger
from backend.database.models import AgentRun, Task
from backend.security.audit import record_audit

log = get_logger("orchestrator")

AUTHORIZED_AGENT_ACTIONS: dict[str, tuple[str, ...]] = {
    "NetworkDiscoveryAgent": ("discover",),
    "NetworkScannerAgent": ("scan",),
    "VulnerabilityAnalysisAgent": ("correlate", "sync_feeds", "import_cves", "set_status"),
    "ConfigurationAuditAgent": ("backup", "audit_config"),
    "NetworkMonitoringAgent": ("probe", "snapshot"),
    "ThreatDetectionAgent": ("evaluate",),
    "AISecurityAdvisor": ("advise", "chat"),
    "ReportingAgent": ("generate",),
    "KnowledgeAgent": ("ingest", "search"),
    "NetworkArchitectAgent": ("analyze_topology", "plan_segmentation", "compare_architecture"),
    "FirewallSecurityAgent": ("analyze_exposure", "audit_saved_config"),
    "ActiveDirectorySecurityAgent": ("analyze_export",),
    "IncidentResponseAgent": ("triage",),
    "ComplianceAgent": ("evaluate",),
}


class Orchestrator:
    def dispatch(
        self,
        db: Session,
        agent_name: str,
        action: str,
        payload: dict[str, Any] | None = None,
        actor: str = "system",
        task_id: str | None = None,
    ) -> dict[str, Any]:
        payload = payload or {}
        from backend.agents.lifecycle import agent_lifecycle

        if not agent_lifecycle.is_running(db):
            from backend.core.errors import Conflict

            raise Conflict(
                "Agent arrêté : aucune tâche n'est acceptée",
                {"hint": "POST /api/v1/agents/control {action: start}", "lifecycle": agent_lifecycle.status(db)["state"]},
            )
        if agent_name not in AUTHORIZED_AGENT_ACTIONS:
            raise ValueError(f"Unknown agent '{agent_name}'")
        if action not in AUTHORIZED_AGENT_ACTIONS[agent_name]:
            raise ValueError(f"Action '{action}' not allowed for '{agent_name}'")

        trace_id = uuid.uuid4().hex
        if task_id is None:
            task = Task(
                agent=agent_name,
                action=action,
                payload=payload,
                requested_by=actor,
                status="running",
                trace_id=trace_id,
            )
            db.add(task)
            db.commit()
            db.refresh(task)
            task_id = task.id
        else:
            task = db.get(Task, task_id)
            if task is None:
                raise ValueError(f"Task '{task_id}' not found")

        message = AgentMessage(
            task_id=task_id,
            trace_id=trace_id,
            source="Orchestrator",
            target=agent_name,
            action=action,
            payload=payload,
            actor=actor,
        )
        started = datetime.now(timezone.utc)
        agent = load_agent(agent_name)
        result: AgentResult = agent.handle(db, message)
        duration_ms = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)

        run = AgentRun(
            task_id=task_id,
            agent_name=agent_name,
            action=action,
            trace_id=trace_id,
            status=result.status,
            input_payload=payload,
            output=result.data,
            error=result.error,
            actor=actor,
            duration_ms=duration_ms,
        )
        db.add(run)
        task.status = "completed" if result.status == "ok" else ("denied" if result.status == "denied" else "failed")
        task.result = result.data
        task.error = result.error
        task.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(run)

        record_audit(db, actor, f"agent.{action}", task_id, details={"agent": agent_name, "status": result.status})
        event_bus.emit_sync(
            "agent.completed",
            {"task_id": task_id, "agent": agent_name, "action": action, "status": result.status, "trace_id": trace_id},
            severity="error" if result.status == "error" else "info",
        )
        log.info("agent_dispatched", extra={"event": "orchestrator", "agent": agent_name, "action": action, "status": result.status, "duration_ms": duration_ms})
        return {
            "task_id": task_id,
            "run_id": run.id,
            "trace_id": trace_id,
            "agent": agent_name,
            "action": action,
            "status": result.status,
            "data": result.data,
            "error": result.error,
            "duration_ms": duration_ms,
        }


orchestrator = Orchestrator()
