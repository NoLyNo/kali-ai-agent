"""Blue Team SOC: incidents, log ingestion and YARA sample analysis."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, File, Form, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.errors import ToolUnavailable, ValidationError
from backend.database.base import get_db
from backend.database.models import Alert, SecurityEvent, SecurityIncident, User
from backend.database.repository import get_or_404
from backend.security.rbac import require_permission
from backend.security.yara_engine import yara_engine
from backend.soc.incidents import create_incident, incident_from_alerts, update_incident
from backend.soc.logs import MAX_BYTES, ingest_log_text

router = APIRouter(prefix="/api/v1/soc", tags=["soc"])

MAX_YARA_BYTES = 2 * 1024 * 1024


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=256)
    description: str = Field(default="", max_length=4000)
    severity: str = Field(default="medium", pattern=r"^(info|low|medium|high|critical)$")
    host_id: str | None = None


class IncidentUpdate(BaseModel):
    status: str | None = Field(default=None, pattern=r"^(new|investigating|contained|resolved|closed|false_positive)$")
    assignee: str | None = Field(default=None, max_length=64)
    note: str | None = Field(default=None, max_length=2000)
    resolution: str | None = Field(default=None, max_length=4000)


class IncidentFromAlerts(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=50)


def _incident_view(incident: SecurityIncident, full: bool = False) -> dict[str, Any]:
    data = {
        "id": incident.id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "assignee": incident.assignee,
        "source": incident.source,
        "host_id": incident.host_id,
        "alert_ids": incident.alert_ids,
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
    }
    if full:
        data.update({"evidence": incident.evidence, "timeline": incident.timeline, "resolution": incident.resolution})
    return data


@router.get("/overview")
def overview(_: User = Depends(require_permission("read")), db: Session = Depends(get_db)):
    incidents = db.query(SecurityIncident).all()
    open_states = {"new", "investigating", "contained"}
    events = db.query(SecurityEvent).all()
    return {
        "incidents": {
            "total": len(incidents),
            "open": sum(1 for i in incidents if i.status in open_states),
            "by_status": dict(Counter(i.status for i in incidents)),
            "by_severity": dict(Counter(i.severity for i in incidents)),
        },
        "events": {"total": len(events), "by_type": dict(Counter(e.event_type for e in events))},
        "alerts_open": db.query(Alert).filter(Alert.status == "open").count(),
        "yara": yara_engine.status(),
    }


@router.get("/incidents")
def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityIncident)
    if status:
        query = query.filter(SecurityIncident.status == status)
    if severity:
        query = query.filter(SecurityIncident.severity == severity)
    rows = query.order_by(SecurityIncident.created_at.desc()).limit(min(limit, 500)).all()
    return [_incident_view(r) for r in rows]


@router.post("/incidents", status_code=201)
def create(
    body: IncidentCreate,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    incident = create_incident(
        db,
        title=body.title,
        description=body.description,
        severity=body.severity,
        source="manual",
        host_id=body.host_id,
        actor=actor.username,
    )
    return _incident_view(incident, full=True)


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return _incident_view(get_or_404(db, SecurityIncident, incident_id), full=True)


@router.patch("/incidents/{incident_id}")
def patch_incident(
    incident_id: str,
    body: IncidentUpdate,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    incident = update_incident(
        db,
        incident_id,
        status=body.status,
        assignee=body.assignee,
        note=body.note,
        resolution=body.resolution,
        actor=actor.username,
    )
    return _incident_view(incident, full=True)


@router.post("/incidents/from-alerts", status_code=201)
def from_alerts(
    body: IncidentFromAlerts,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    incident = incident_from_alerts(db, body.alert_ids, actor.username)
    return _incident_view(incident, full=True)


@router.post("/logs/ingest")
async def ingest_logs(
    file: UploadFile = File(...),
    source: str | None = Form(default=None),
    actor: User = Depends(require_permission("monitor")),
    db: Session = Depends(get_db),
):
    content = await file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValidationError("Log file larger than the 5 MB limit", {"max_bytes": MAX_BYTES})
    text = content.decode("utf-8", errors="replace")
    return ingest_log_text(db, text, source or file.filename or "upload", actor.username)


@router.get("/events")
def list_events(
    event_type: str | None = None,
    limit: int = 200,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    rows = query.order_by(SecurityEvent.id.desc()).limit(min(limit, 1000)).all()
    return [
        {
            "id": e.id,
            "created_at": e.created_at,
            "source": e.source,
            "event_type": e.event_type,
            "severity": e.severity,
            "source_ip": e.source_ip,
            "username": e.username,
            "message": e.message,
            "raw": e.raw,
        }
        for e in rows
    ]


@router.get("/hunt")
def threat_hunt(
    q: str,
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Search one indicator across events, alerts, findings and incidents."""
    from sqlalchemy import or_

    from backend.database.models import Finding

    if len(q.strip()) < 2:
        raise ValidationError("Indicator too short", {"q": q})
    like = f"%{q.strip()}%"
    limit = min(max(1, limit), 200)
    events = (
        db.query(SecurityEvent)
        .filter(or_(SecurityEvent.message.like(like), SecurityEvent.raw.like(like), SecurityEvent.source_ip.like(like), SecurityEvent.username.like(like), SecurityEvent.event_type.like(like)))
        .order_by(SecurityEvent.id.desc())
        .limit(limit)
        .all()
    )
    alerts = db.query(Alert).filter(or_(Alert.title.like(like), Alert.description.like(like), Alert.rule_id.like(like))).limit(limit).all()
    findings = db.query(Finding).filter(or_(Finding.title.like(like), Finding.cve_id.like(like), Finding.detected_version.like(like))).limit(limit).all()
    incidents = db.query(SecurityIncident).filter(or_(SecurityIncident.title.like(like), SecurityIncident.description.like(like))).limit(limit).all()
    return {
        "indicator": q,
        "counts": {"events": len(events), "alerts": len(alerts), "findings": len(findings), "incidents": len(incidents)},
        "events": [{"id": e.id, "event_type": e.event_type, "source_ip": e.source_ip, "username": e.username, "message": e.message[:300]} for e in events],
        "alerts": [{"id": a.id, "rule_id": a.rule_id, "title": a.title, "severity": a.severity, "status": a.status} for a in alerts],
        "findings": [{"id": f.id, "title": f.title, "cve_id": f.cve_id, "severity": f.severity, "status": f.status} for f in findings],
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status} for i in incidents],
    }


@router.get("/playbooks")
def get_playbooks(_: User = Depends(require_permission("read"))):
    from backend.soc.playbooks import catalog

    return {"playbooks": catalog(), "notice": "Procédures destinées à un humain : jamais exécutées par la plateforme."}


@router.get("/incidents/{incident_id}/playbook")
def get_incident_playbook(
    incident_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.soc.playbooks import playbook_for

    incident = get_or_404(db, SecurityIncident, incident_id)
    return playbook_for(incident)


@router.get("/yara/status")
def yara_status(_: User = Depends(require_permission("read"))):
    return yara_engine.status()


@router.post("/yara/scan")
async def yara_scan(
    file: UploadFile = File(...),
    _: User = Depends(require_permission("monitor")),
):
    if not yara_engine.available:
        raise ToolUnavailable("Moteur YARA indisponible", yara_engine.status())
    content = await file.read(MAX_YARA_BYTES + 1)
    if len(content) > MAX_YARA_BYTES:
        raise ValidationError("Sample larger than the 2 MB limit", {"max_bytes": MAX_YARA_BYTES})
    result = yara_engine.scan_bytes(content)
    return {"filename": file.filename, **result}
