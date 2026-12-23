"""2. Network Scanner Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.scanners.scanner import DEFAULT_PORTS, ScannerEngine


class NetworkScannerAgent(BaseAgent):
    name = "NetworkScannerAgent"
    actions = ("scan",)
    required_permission = "scan"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        return ScannerEngine().scan(
            db,
            target=str(payload.get("target", "")),
            ports=str(payload.get("ports", DEFAULT_PORTS)),
            tool=str(payload.get("tool", "auto")),
            actor=message.actor,
        )
