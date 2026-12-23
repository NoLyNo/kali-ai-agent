"""Incident lifecycle: qualification, assignment, timeline and resolution."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound, ValidationError
from backend.database.models import Alert, SecurityIncident
from backend.security.audit import record_audit

INCIDENT_STATUSES = ("new", "investigating", "contained", "resolved", "closed", "false_positive")
SEVERITIES = ("info", "low", "medium", "high", "critical")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _entry(actor: str, action: str, note: str = "") -> dict[str, Any]:
    return {"at": _now(), "actor": actor, "action": action, "note": note[:500]}


def create_incident(
    db: Session,
    *,
    title: str,
    description: str = "",
    severity: str = "medium",
    source: str = "manual",
    alert_ids: list[str] | None = None,
    host_id: str | None = None,
    evidence: dict[str, Any] | None = None,
    actor: str = "system",
) -> SecurityIncident:
    if severity not in SEVERITIES:
        raise ValidationError("Unknown severity", {"severity": severity, "available": list(SEVERITIES)})
    incident = SecurityIncident(
        title=title[:256],
        description=description,
        severity=severity,
        status="new",
        source=source,
        host_id=host_id,
        alert_ids=alert_ids or [],
        evidence=evidence or {},
        timeline=[_entry(actor, "created", description)],
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    record_audit(db, actor, "incident.create", incident.id, details={"source": source, "severity": severity})
    return incident


def incident_from_alerts(db: Session, alert_ids: list[str], actor: str) -> SecurityIncident:
    alerts = db.query(Alert).filter(Alert.id.in_(alert_ids)).all()
    if not alerts:
        raise NotFound("No matching alerts", {"alert_ids": alert_ids})
    severity_rank = {s: i for i, s in enumerate(SEVERITIES)}
    worst = max((a.severity for a in alerts), key=lambda s: severity_rank.get(s, 0), default="medium")
    host_ids = {a.host_id for a in alerts if a.host_id}
    return create_incident(
        db,
        title=f"Incident regroupant {len(alerts)} alerte(s) : {alerts[0].title[:150]}",
        description="\n".join(f"- [{a.severity}] {a.title}: {a.description}" for a in alerts)[:4000],
        severity=worst if worst in SEVERITIES else "medium",
        source="alert_correlation",
        alert_ids=[a.id for a in alerts],
        host_id=next(iter(host_ids)) if len(host_ids) == 1 else None,
        evidence={"alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity} for a in alerts]},
        actor=actor,
    )


def update_incident(
    db: Session,
    incident_id: str,
    *,
    status: str | None = None,
    assignee: str | None = None,
    note: str | None = None,
    resolution: str | None = None,
    actor: str,
) -> SecurityIncident:
    incident = db.get(SecurityIncident, incident_id)
    if incident is None:
        raise NotFound("Incident not found", {"incident_id": incident_id})
    changed: list[str] = []
    if status is not None:
        if status not in INCIDENT_STATUSES:
            raise ValidationError("Unknown incident status", {"status": status, "available": list(INCIDENT_STATUSES)})
        if status != incident.status:
            incident.timeline = [*(incident.timeline or []), _entry(actor, f"status:{incident.status}->{status}", note or "")]
            incident.status = status
            changed.append("status")
    if assignee is not None and assignee != incident.assignee:
        incident.assignee = assignee[:64]
        incident.timeline = [*(incident.timeline or []), _entry(actor, f"assigned:{assignee}")]
        changed.append("assignee")
    if resolution is not None:
        incident.resolution = resolution[:4000]
        changed.append("resolution")
    if note and not status:
        incident.timeline = [*(incident.timeline or []), _entry(actor, "note", note)]
        changed.append("note")
    db.commit()
    db.refresh(incident)
    record_audit(db, actor, "incident.update", incident.id, details={"changed": changed})
    return incident
