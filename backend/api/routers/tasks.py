"""Task orchestration and agent catalog endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.agents.orchestrator import AUTHORIZED_AGENT_ACTIONS, orchestrator
from backend.agents.registry import agent_catalog
from pydantic import BaseModel, Field

from backend.api.schemas import TaskCreate
from backend.core.errors import ValidationError
from backend.database.base import get_db
from backend.database.models import AgentRun, Task, TaskEvent, User
from backend.database.repository import get_or_404, list_all
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["tasks"])


class AgentControl(BaseModel):
    action: str = Field(pattern=r"^(start|stop)$")


@router.get("/agents/lifecycle")
def get_lifecycle(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.agents.lifecycle import agent_lifecycle

    return agent_lifecycle.status(db)


@router.post("/agents/control")
def control_agent(
    body: AgentControl,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    """Drive the EXISTING orchestrator lifecycle (start/stop), persisted and audited."""
    from backend.agents.lifecycle import agent_lifecycle
    from backend.security.audit import record_audit

    result = agent_lifecycle.start(db, actor.username) if body.action == "start" else agent_lifecycle.stop(db, actor.username)
    record_audit(db, actor.username, f"agent.control.{body.action}", details={"state": result["state"]})
    return result


@router.get("/agents")
def get_agents(_: User = Depends(require_permission("read"))):
    return {
        "agents": [
            {**item, "actions": list(AUTHORIZED_AGENT_ACTIONS.get(item["name"], ()))}
            for item in agent_catalog()
        ]
    }


@router.post("/tasks")
def create_task(
    body: TaskCreate,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    if body.agent not in AUTHORIZED_AGENT_ACTIONS:
        raise ValidationError("Unknown agent", {"agent": body.agent})
    if body.action not in AUTHORIZED_AGENT_ACTIONS[body.agent]:
        raise ValidationError("Action not allowed for agent", {"agent": body.agent, "action": body.action})
    return orchestrator.dispatch(db, body.agent, body.action, body.payload, actor=actor.username)


@router.get("/tasks")
def get_tasks(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, Task, limit=limit, offset=offset)


@router.get("/tasks/{task_id}")
def get_task(
    task_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    task = get_or_404(db, Task, task_id)
    runs = db.query(AgentRun).filter(AgentRun.task_id == task.id).all()
    events = db.query(TaskEvent).filter(TaskEvent.task_id == task.id).all()
    return {
        "id": task.id,
        "agent": task.agent,
        "action": task.action,
        "payload": task.payload,
        "status": task.status,
        "result": task.result,
        "error": task.error,
        "requested_by": task.requested_by,
        "trace_id": task.trace_id,
        "created_at": task.created_at,
        "completed_at": task.completed_at,
        "runs": [
            {
                "id": r.id,
                "agent_name": r.agent_name,
                "action": r.action,
                "trace_id": r.trace_id,
                "status": r.status,
                "error": r.error,
                "duration_ms": r.duration_ms,
                "created_at": r.created_at,
            }
            for r in runs
        ],
        "events": [{"id": e.id, "level": e.level, "message": e.message, "created_at": e.created_at} for e in events],
    }
