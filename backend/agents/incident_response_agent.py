"""13. Incident Response Agent: triage of a real incident with its playbook."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.core.errors import ValidationError
from backend.database.models import Alert, SecurityIncident
from backend.soc.playbooks import playbook_for


class IncidentResponseAgent(BaseAgent):
    name = "IncidentResponseAgent"
    actions = ("triage",)
    required_permission = "analyze"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        incident_id = message.payload.get("incident_id")
        if not incident_id:
            raise ValidationError("incident_id is required", {"example": {"incident_id": "<id>"}})
        incident = db.get(SecurityIncident, str(incident_id))
        if incident is None:
            return {"status": "unavailable", "reason": f"Incident {incident_id} introuvable."}

        alerts = db.query(Alert).filter(Alert.id.in_(incident.alert_ids or [])).all() if incident.alert_ids else []
        playbook = playbook_for(incident)
        open_alerts = [a for a in alerts if a.status == "open"]
        triage = {
            "severity": incident.severity,
            "status": incident.status,
            "assignee": incident.assignee,
            "linked_alerts": len(alerts),
            "open_alerts": len(open_alerts),
            "timeline_entries": len(incident.timeline or []),
        }
        if incident.status in {"resolved", "closed"}:
            next_action = "Incident clôturé : vérifier la présence de preuves avant archivage."
        elif incident.status == "new":
            next_action = "Qualifier et assigner l'incident (étape 1 du playbook)."
        elif not incident.assignee:
            next_action = "Assigner un analyste responsable."
        else:
            next_action = "Poursuivre le playbook et documenter chaque action dans la chronologie."

        return {
            "status": "ok",
            "incident": {"id": incident.id, "title": incident.title, "source": incident.source, "description": incident.description[:800]},
            "triage": triage,
            "alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity, "status": a.status, "description": a.description[:200]} for a in alerts[:10]],
            "playbook": {"key": playbook["key"], "title": playbook["title"], "steps": playbook["steps"]},
            "next_action": next_action,
        }
