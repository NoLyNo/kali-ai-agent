"""Live monitoring, deterministic detection rules, alerts and WebSocket events."""

from __future__ import annotations

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from backend.api.schemas import AlertStatusUpdate
from backend.core.errors import Unauthorized
from backend.core.events import event_bus
from backend.database.base import get_db
from backend.database.models import Alert, Host, MonitorSample, User
from backend.database.repository import get_or_404, list_all
from backend.detection.engine import detection_engine
from backend.monitoring.engine import MonitoringEngine
from backend.security.rbac import require_permission
from backend.security.tokens import decode_token

router = APIRouter(prefix="/api/v1", tags=["monitoring"])


@router.post("/monitoring/poll")
def poll_monitoring(
    target: str | None = None,
    actor: User = Depends(require_permission("monitor")),
    db: Session = Depends(get_db),
):
    result = MonitoringEngine().poll(db, target=target, actor=actor.username)
    result["detection"] = detection_engine.evaluate(db)
    return result


@router.get("/monitoring/samples")
def get_samples(
    limit: int = 500,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = db.query(MonitorSample).order_by(MonitorSample.created_at.desc()).limit(limit).all()
    ips = {h.id: h.ip for h in db.query(Host).all()}
    return [
        {
            "id": r.id,
            "host_id": r.host_id,
            "ip": ips.get(r.host_id),
            "reachable": r.reachable,
            "latency_ms": r.latency_ms,
            "packet_loss_pct": r.packet_loss_pct,
            "method": r.method,
            "details": r.details,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/monitoring/snapshot")
def get_snapshot(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return {"hosts": MonitoringEngine.snapshot(db)}


@router.get("/monitoring/alerts")
def get_alerts(
    limit: int = 200,
    status: str | None = None,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    return list_all_query(db, query, limit=limit)


@router.patch("/monitoring/alerts/{alert_id}")
def update_alert(
    alert_id: str,
    body: AlertStatusUpdate,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    alert = get_or_404(db, Alert, alert_id)
    alert.status = body.status
    db.commit()
    db.refresh(alert)
    from backend.security.audit import record_audit

    record_audit(db, actor.username, "alert.status_change", alert_id, details={"status": body.status})
    return {"id": alert.id, "status": alert.status}


@router.post("/monitoring/detect")
def run_detection(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    out = detection_engine.evaluate(db)
    from backend.security.audit import record_audit

    record_audit(db, actor.username, "detection.evaluate", details=out)
    return out


@router.get("/events/history")
def events_history(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
):
    return {"events": [e.model_dump(mode="json") for e in event_bus.history(limit=limit)]}


def list_all_query(db: Session, query, limit: int):
    rows = query.order_by(Alert.created_at.desc()).limit(limit).all()
    ips = {h.id: h.ip for h in db.query(Host).all()}
    return [
        {
            "id": a.id,
            "host_id": a.host_id,
            "ip": ips.get(a.host_id),
            "rule_id": a.rule_id,
            "title": a.title,
            "description": a.description,
            "severity": a.severity,
            "category": a.category,
            "status": a.status,
            "evidence": a.evidence,
            "created_at": a.created_at,
        }
        for a in rows
    ]


ws_router = APIRouter(tags=["monitoring"])


@ws_router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):
    # Preferred: token sent as a WebSocket subprotocol ("bearer", <token>) so it
    # never appears in URLs/logs. Query parameter kept as a documented fallback.
    protocols = [p.strip() for p in (websocket.headers.get("sec-websocket-protocol") or "").split(",") if p.strip()]
    token = ""
    selected_subprotocol: str | None = None
    if len(protocols) >= 2 and protocols[0].lower() == "bearer":
        token = protocols[1]
        selected_subprotocol = "bearer"
    if not token:
        token = websocket.query_params.get("token", "")
    if not token:
        await websocket.close(code=1008, reason="Missing authentication token")
        return
    try:
        decode_token(token)
    except Unauthorized:
        await websocket.close(code=1008, reason="Invalid token")
        return
    await websocket.accept(subprotocol=selected_subprotocol)
    try:
        async for event in event_bus.subscribe(["*"]):
            await websocket.send_json(event.model_dump(mode="json"))
    except WebSocketDisconnect:
        return
