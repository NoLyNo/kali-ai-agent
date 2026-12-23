"""Agent message contract and base class."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import PolicyDenied, ValidationError


@dataclass
class AgentMessage:
    task_id: str
    trace_id: str
    source: str
    target: str
    action: str
    payload: dict[str, Any] = field(default_factory=dict)
    actor: str = "system"


@dataclass
class AgentResult:
    agent: str
    status: str  # ok | denied | error
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    events: list[str] = field(default_factory=list)


class BaseAgent:
    name: str = "base"
    actions: tuple[str, ...] = ()
    required_permission: str = "read"

    def handle(self, db: Session, message: AgentMessage) -> AgentResult:
        if message.action not in self.actions:
            return AgentResult(self.name, "error", error=f"Action '{message.action}' unsupported by {self.name}")
        try:
            data = self.execute(db, message)
            return AgentResult(self.name, "ok", data=data)
        except (PolicyDenied, ValidationError, PermissionError, ValueError) as exc:
            return AgentResult(self.name, "denied" if isinstance(exc, PolicyDenied) else "error", error=exc.message if hasattr(exc, "message") else str(exc))
        except Exception as exc:
            return AgentResult(self.name, "error", error=f"{type(exc).__name__}: {exc}")

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        raise NotImplementedError
