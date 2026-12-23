"""Network discovery API: persistent jobs, cancellation and the centralized inventory."""

from __future__ import annotations

import ipaddress

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import Host, NetworkDiscoveryJob, Service, User
from backend.discovery.jobs import discovery_job_manager
from backend.network.ip_utils import assert_authorized_target
from backend.security.audit import record_audit
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1/discovery", tags=["discovery"])

KNOWN_METHODS = ("arp", "icmp", "tcp")


class DiscoveryStart(BaseModel):
    cidr: str = Field(min_length=3, max_length=64)
    interface: str | None = Field(default=None, max_length=64)
    methods: list[str] = Field(default_factory=list, max_length=6)
    exclusions: list[str] = Field(default_factory=list, max_length=64)
    timeout_ms: int = Field(default=1000, ge=100, le=10000)
    max_concurrency: int = Field(default=1, ge=1, le=4)


class ExtendedDiscoveryStart(BaseModel):
    subnets: list[str] = Field(min_length=1, max_length=16)
    methods: list[str] = Field(default_factory=list, max_length=6)
    exclusions: list[str] = Field(default_factory=list, max_length=64)


def _job_view(job: NetworkDiscoveryJob) -> dict:
    return {
        "id": job.id,
        "target_cidr": job.target_cidr,
        "mode": job.mode,
        "scopes": job.scopes,
        "interface": job.interface,
        "methods": job.methods,
        "exclusions": job.exclusions,
        "status": job.status,
        "progress": job.progress,
        "error": job.error,
        "requested_by": job.requested_by,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
    }


@router.post("/start", status_code=202)
def start_discovery(
    body: DiscoveryStart,
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    # Scope validated server-side BEFORE anything runs.
    assert_authorized_target(body.cidr, db=db)
    for excluded in body.exclusions:
        try:
            ipaddress.ip_network(excluded, strict=False)
        except ValueError as exc:
            from backend.core.errors import ValidationError

            raise ValidationError("Invalid exclusion", {"value": excluded}) from exc
    unknown = sorted(set(body.methods) - set(KNOWN_METHODS))
    if unknown:
        from backend.core.errors import ValidationError

        raise ValidationError("Unknown discovery methods", {"methods": unknown, "available": list(KNOWN_METHODS)})

    job = discovery_job_manager.start(
        db,
        target=body.cidr,
        interface=body.interface or "",
        methods=body.methods,
        exclusions=body.exclusions,
        timeout_ms=body.timeout_ms,
        max_concurrency=body.max_concurrency,
        actor=actor.username,
    )
    record_audit(db, actor.username, "discovery.start", job.id, details={"cidr": body.cidr, "methods": body.methods})
    return _job_view(job)


@router.post("/auto/start", status_code=202)
def start_auto_discovery(
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    """Zero-config discovery: detects local interfaces, derives authorized scopes and runs them.

    Unauthorized subnets are only proposed - never probed.
    """
    from backend.core.errors import ValidationError
    from backend.discovery.scopes import derive_scopes
    from backend.tools.registry import tool_registry

    facts = tool_registry.execute("local_network_facts", {}, actor=actor.username, db=db)
    if facts.status != "ok":
        raise ValidationError("Impossible de lire les interfaces locales", {"error": facts.error})
    derived = derive_scopes(facts.parsed, db=db)
    runnable = derived["runnable"]
    if not runnable:
        raise ValidationError(
            "Aucune plage locale autorisée pour la découverte automatique",
            {
                "authorized_networks": derived["authorized_networks"],
                "detected": [s["cidr"] for s in derived["scopes"]],
                "proposed": derived["proposed"],
                "hint": "Autorisez votre sous-réseau local dans Paramètres → Plages autorisées (uniquement si vous êtes autorisé à l'auditer).",
            },
        )
    job = discovery_job_manager.start(
        db,
        target=",".join(runnable),
        interface="",
        methods=[],
        exclusions=[],
        timeout_ms=1000,
        max_concurrency=1,
        actor=actor.username,
        mode="auto",
        scopes=runnable,
    )
    record_audit(db, actor.username, "discovery.auto_start", job.id, details={"scopes": runnable})
    return _job_view(job)


@router.post("/extended/start", status_code=202)
def start_extended_discovery(
    body: ExtendedDiscoveryStart,
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    """Extended discovery: every subnet must be explicitly authorized."""
    for subnet in body.subnets:
        assert_authorized_target(subnet, db=db)
    job = discovery_job_manager.start(
        db,
        target=",".join(body.subnets),
        interface="",
        methods=body.methods,
        exclusions=body.exclusions,
        timeout_ms=1000,
        max_concurrency=1,
        actor=actor.username,
        mode="extended",
        scopes=body.subnets,
    )
    record_audit(db, actor.username, "discovery.extended_start", job.id, details={"scopes": body.subnets})
    return _job_view(job)


@router.get("/jobs")
def list_jobs(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = db.query(NetworkDiscoveryJob).order_by(NetworkDiscoveryJob.created_at.desc()).limit(min(max(1, limit), 200)).all()
    return [_job_view(job) for job in rows]


@router.get("/jobs/{job_id}")
def get_job(
    job_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.repository import get_or_404

    return _job_view(get_or_404(db, NetworkDiscoveryJob, job_id))


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    result = discovery_job_manager.cancel(db, job_id, actor.username)
    record_audit(db, actor.username, "discovery.cancel", job_id, details={"result": result.get("status")})
    return result


@router.get("/local-scopes")
def local_scopes(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Detected interfaces and derived discovery scopes - no scan is performed."""
    from backend.discovery.scopes import derive_scopes
    from backend.tools.registry import tool_registry

    facts_result = tool_registry.execute("local_network_facts", {}, actor="system", db=db)
    if facts_result.status != "ok":
        return {"status": facts_result.status, "error": facts_result.error, "interfaces": [], "scopes": [], "note": "Impossible de lire les interfaces locales."}
    facts = facts_result.parsed
    derived = derive_scopes(facts, db=db)
    interfaces = [
        {
            "name": i["name"],
            "type": i["type"],
            "is_up": i["is_up"],
            "mac": i.get("mac"),
            "ipv4": i["ipv4"],
            "ipv6_count": len(i.get("ipv6", [])),
        }
        for i in facts.get("interfaces", [])
    ]
    return {"status": "ok", "interfaces": interfaces, **derived}


@router.get("/devices/{host_id}")
def get_device(
    host_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import DeviceDiscoverySource, DeviceObservation
    from backend.database.repository import get_or_404
    from backend.discovery.identification import identification_history

    host = get_or_404(db, Host, host_id)
    services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()
    observations = (
        db.query(DeviceObservation)
        .filter(DeviceObservation.host_id == host.id)
        .order_by(DeviceObservation.observed_at.desc())
        .limit(50)
        .all()
    )
    sources = db.query(DeviceDiscoverySource).filter(DeviceDiscoverySource.host_id == host.id).all()
    return {
        "host_id": host.id,
        "ip": host.ip,
        "mac": host.mac,
        "hostname": host.hostname,
        "vendor": host.vendor,
        "vendor_source": host.vendor_source,
        "device_type": host.device_type,
        "os_guess": host.os_guess,
        "reachability": host.status,
        "identification_status": host.identification_status,
        "confidence": host.confidence,
        "management_status": host.management_status,
        "first_seen": host.first_seen,
        "last_seen": host.last_seen,
        "services": [{"port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product, "version": s.version} for s in services],
        "observations": [{"source": o.source, "observed_at": o.observed_at, "confidence": o.confidence, "data": o.data} for o in observations],
        "discovery_sources": [{"source": s.source, "first": s.first_observed_at, "last": s.last_observed_at, "count": s.observations_count} for s in sources],
        "identification_history": identification_history(db, host.id, limit=20),
    }


@router.get("/devices/{host_id}/interfaces")
def device_interfaces(
    host_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import DeviceInterface
    from backend.database.repository import get_or_404

    get_or_404(db, Host, host_id)
    rows = db.query(DeviceInterface).filter(DeviceInterface.host_id == host_id).all()
    return [
        {"id": r.id, "name": r.name, "mac": r.mac, "ip_addresses": r.ip_addresses, "vlan": r.vlan, "status": r.status, "source": r.source, "last_seen": r.last_seen}
        for r in rows
    ]


@router.post("/devices/{host_id}/interfaces/collect")
def collect_device_interfaces(
    host_id: str,
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    from backend.discovery.interfaces import collect_interfaces
    from backend.security.audit import record_audit

    result = collect_interfaces(db, host_id, actor.username)
    record_audit(db, actor.username, "discovery.interfaces", host_id, details={"status": result["status"], "count": result.get("interfaces", 0)})
    return result


@router.post("/devices/{host_id}/identify")
def identify_device(
    host_id: str,
    actor: User = Depends(require_permission("discover")),
    db: Session = Depends(get_db),
):
    from backend.discovery.identification import identify_host

    result = identify_host(db, host_id, actor.username)
    record_audit(db, actor.username, "discovery.identify", host_id, details={"device_type": result["device_type"], "confidence": result["confidence"]})
    return result


@router.get("/devices/{host_id}/identification-history")
def device_identification_history(
    host_id: str,
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.discovery.identification import identification_history

    return {"host_id": host_id, "history": identification_history(db, host_id, limit)}


@router.get("/devices")
def list_devices(
    limit: int = 200,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    hosts = db.query(Host).limit(min(max(1, limit), 1000)).all()
    services: dict[str, list[Service]] = {}
    for service in db.query(Service).filter(Service.state == "open").all():
        services.setdefault(service.host_id, []).append(service)
    return [
        {
            "host_id": host.id,
            "ip": host.ip,
            "mac": host.mac,
            "hostname": host.hostname,
            "vendor": host.vendor,
            "vendor_source": host.vendor_source,
            "device_type": host.device_type,
            "os_guess": host.os_guess,
            "reachability": host.status,
            "identification_status": host.identification_status,
            "confidence": host.confidence,
            "management_status": host.management_status,
            "services": [{"port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product} for s in services.get(host.id, [])],
            "service_count": len(services.get(host.id, [])),
            "discovery_source": host.discovery_source,
            "first_seen": host.first_seen,
            "last_seen": host.last_seen,
        }
        for host in hosts
    ]
