"""6. Threat Detection Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.detection.engine import detection_engine


class ThreatDetectionAgent(BaseAgent):
    name = "ThreatDetectionAgent"
    actions = ("evaluate",)
    required_permission = "analyze"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        return detection_engine.evaluate(db)
