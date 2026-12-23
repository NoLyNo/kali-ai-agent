"""Structured agent events: validated, persisted and published on the internal bus."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.contracts.messages import AgentEvent, AgentMessage
from backend.core.events import event_bus
from backend.database.models import AgentMessageRecord


def publish(
    db: Session,
    event: AgentEvent,
    *,
    mission_id: str,
    agent_id: str,
    task_id: str | None = None,
    payload: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> AgentMessage:
    """Validate (data-only payload), persist and emit one message."""
    message = AgentMessage(
        event=event,
        mission_id=mission_id,
        agent_id=agent_id,
        task_id=task_id,
        payload=payload or {},
        **({"correlation_id": correlation_id} if correlation_id else {}),
    )
    db.add(
        AgentMessageRecord(
            id=message.message_id,
            mission_id=message.mission_id,
            task_id=message.task_id,
            agent_id=message.agent_id,
            event=message.event.value,
            payload=message.payload,
            correlation_id=message.correlation_id,
        )
    )
    db.commit()
    event_bus.emit_sync(f"mission.{message.event.value.lower()}", message.model_dump(mode="json"))
    return message


def history(db: Session, mission_id: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = (
        db.query(AgentMessageRecord)
        .filter(AgentMessageRecord.mission_id == mission_id)
        .order_by(AgentMessageRecord.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {"id": r.id, "event": r.event, "agent_id": r.agent_id, "task_id": r.task_id, "payload": r.payload, "created_at": r.created_at}
        for r in rows
    ]
