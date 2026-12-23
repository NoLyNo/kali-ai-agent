"""5. Network Monitoring Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.monitoring.engine import MonitoringEngine


class NetworkMonitoringAgent(BaseAgent):
    name = "NetworkMonitoringAgent"
    actions = ("probe", "snapshot")
    required_permission = "monitor"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        if message.action == "snapshot":
            return {"hosts": MonitoringEngine.snapshot(db)}
        return MonitoringEngine().poll(db, target=message.payload.get("target"), actor=message.actor)
