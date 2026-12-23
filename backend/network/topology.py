"""Upsert real discovered hosts, services and topology edges into the database."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.events import event_bus
from backend.database.models import Host, Service, TopologyEdge
from backend.security.policy import PolicyGuard


def upsert_host(db: Session, data: dict[str, Any], guard: PolicyGuard | None = None, actor: str = "system") -> tuple[Host, bool]:
    """Return (host, is_new). Refuses to store hosts outside authorized scope."""
    ip = data.get("ip")
    try:
        ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid host IP: {ip}")
    guard = guard or PolicyGuard()
    if not guard.is_authorized(ip, db=db):
        raise PermissionError(f"Host {ip} is outside authorized networks")

    now = datetime.now(timezone.utc)
    host = db.query(Host).filter(Host.ip == ip).first()
    is_new = host is None
    if host is None:
        host = Host(ip=ip, first_seen=now, last_seen=now, discovery_source=data.get("discovery_source"))
        db.add(host)
    for field in ("mac", "hostname", "vendor", "device_type", "os_guess", "discovery_source"):
        if data.get(field) is not None:
            setattr(host, field, data[field])
    host.status = data.get("status", "up")
    host.last_seen = now
    db.commit()
    db.refresh(host)
    if is_new:
        event_bus.emit_sync("host.discovered", {"ip": ip, "source": data.get("discovery_source")})
    return host, is_new


def upsert_service(db: Session, host: Host, service_data: dict[str, Any]) -> Service:
    port = int(service_data["port"])
    protocol = service_data.get("protocol", "tcp")
    service = (
        db.query(Service)
        .filter(Service.host_id == host.id, Service.port == port, Service.protocol == protocol)
        .first()
    )
    if service is None:
        service = Service(host_id=host.id, port=port, protocol=protocol)
        db.add(service)
    for field in ("state", "name", "product", "version", "banner", "cpe", "evidence"):
        if service_data.get(field) is not None:
            setattr(service, field, service_data[field])
    db.commit()
    db.refresh(service)
    return service


def add_topology_edge(db: Session, source_id: str, target_id: str, relation: str = "l3", evidence: dict | None = None) -> TopologyEdge:
    existing = (
        db.query(TopologyEdge)
        .filter(
            TopologyEdge.source_host_id == source_id,
            TopologyEdge.target_host_id == target_id,
            TopologyEdge.relation == relation,
        )
        .first()
    )
    if existing:
        existing.evidence = evidence or existing.evidence
        db.commit()
        db.refresh(existing)
        return existing
    edge = TopologyEdge(source_host_id=source_id, target_host_id=target_id, relation=relation, evidence=evidence or {})
    db.add(edge)
    db.commit()
    db.refresh(edge)
    return edge
