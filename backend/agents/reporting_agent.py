"""9. Reporting Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.reporting.generator import generate_report


class ReportingAgent(BaseAgent):
    name = "ReportingAgent"
    actions = ("generate",)
    required_permission = "report"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        return generate_report(
            db,
            title=str(payload.get("title", "Rapport d'audit")),
            report_type=str(payload.get("report_type", "audit")),
            fmt=str(payload.get("format", "html")),
            actor=message.actor,
        )
