"""Host inventory, services and L3 topology endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import Host, Service, TopologyEdge, User
from backend.database.repository import get_or_404, list_all
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["hosts"])


@router.get("/hosts")
def get_hosts(
    limit: int = 200,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    hosts = list_all(db, Host, limit=limit, offset=offset)
    return [
        {
            "id": h.id,
            "ip": h.ip,
            "mac": h.mac,
            "hostname": h.hostname,
            "vendor": h.vendor,
            "device_type": h.device_type,
            "os_guess": h.os_guess,
            "status": h.status,
            "discovery_source": h.discovery_source,
            "first_seen": h.first_seen,
            "last_seen": h.last_seen,
            "open_ports": db.query(Service).filter(Service.host_id == h.id, Service.state == "open").count(),
        }
        for h in hosts
    ]


@router.get("/hosts/{host_id}")
def get_host(
    host_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    host = get_or_404(db, Host, host_id)
    services = db.query(Service).filter(Service.host_id == host.id).all()
    return {
        "id": host.id,
        "ip": host.ip,
        "mac": host.mac,
        "hostname": host.hostname,
        "vendor": host.vendor,
        "device_type": host.device_type,
        "os_guess": host.os_guess,
        "status": host.status,
        "first_seen": host.first_seen,
        "last_seen": host.last_seen,
        "discovery_source": host.discovery_source,
        "services": [
            {
                "id": s.id,
                "port": s.port,
                "protocol": s.protocol,
                "state": s.state,
                "name": s.name,
                "product": s.product,
                "version": s.version,
                "banner": s.banner,
                "cpe": s.cpe,
            }
            for s in services
        ],
    }


@router.patch("/hosts/{host_id}/criticality")
def set_host_criticality(
    host_id: str,
    criticality: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.core.errors import ValidationError
    from backend.security.audit import record_audit

    host = get_or_404(db, Host, host_id)
    if criticality not in {"unknown", "low", "medium", "high", "critical"}:
        raise ValidationError("Unknown criticality", {"criticality": criticality, "available": ["unknown", "low", "medium", "high", "critical"]})
    old = host.criticality
    host.criticality = criticality
    db.commit()
    record_audit(db, actor.username, "host.criticality", host.id, details={"from": old, "to": criticality})
    return {"id": host.id, "ip": host.ip, "criticality": host.criticality}


@router.get("/topology")
def get_topology(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    hosts = db.query(Host).all()
    by_id = {h.id: {"id": h.id, "ip": h.ip, "hostname": h.hostname, "mac": h.mac, "vendor": h.vendor, "status": h.status} for h in hosts}
    edges = db.query(TopologyEdge).all()
    return {
        "nodes": list(by_id.values()),
        "edges": [
            {
                "id": e.id,
                "source": by_id.get(e.source_host_id, {}).get("ip", e.source_host_id),
                "target": by_id.get(e.target_host_id, {}).get("ip", e.target_host_id),
                "relation": e.relation,
                "evidence": e.evidence,
            }
            for e in edges
            if e.source_host_id in by_id and e.target_host_id in by_id
        ],
    }


@router.get("/services")
def get_services(
    limit: int = 500,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = db.query(Service).limit(limit).all()
    ips = {h.id: h.ip for h in db.query(Host).all()}
    return [
        {
            "id": s.id,
            "host_id": s.host_id,
            "ip": ips.get(s.host_id),
            "port": s.port,
            "protocol": s.protocol,
            "state": s.state,
            "name": s.name,
            "product": s.product,
            "version": s.version,
            "banner": s.banner,
            "cpe": s.cpe,
        }
        for s in rows
    ]
