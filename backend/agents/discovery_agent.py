"""1. Network Discovery Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.scanners.discovery import DiscoveryEngine


class DiscoveryAgent(BaseAgent):
    name = "NetworkDiscoveryAgent"
    actions = ("discover",)
    required_permission = "scan"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        return DiscoveryEngine().discover(
            db,
            target=str(payload.get("target", "")),
            tool=payload.get("tool"),
            actor=message.actor,
        )
