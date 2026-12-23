"""Equipment onboarding: register a host, scan it, collect its configuration over SSH
and produce remediation proposals.

Each step reports its own real outcome (ok / denied / error). Nothing is simulated:
if SSH is not configured or the host is unreachable, the step says so explicitly.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import ConnectionCreate, CredentialCreate, EquipmentOnboard
from backend.backups.adapters import ADAPTERS
from backend.backups.service import BackupService
from backend.core.errors import AppError, ValidationError
from backend.database.base import get_db
from backend.database.models import Finding, Host, Recommendation, User
from backend.network.ip_utils import assert_authorized_target
from backend.network.topology import upsert_host
from backend.recommendations.engine import generate_recommendations
from backend.scanners.scanner import ScannerEngine
from backend.security.audit import record_audit
from backend.security.policy import PolicyGuard
from backend.security.rbac import require_permission
from backend.tools.registry import tool_registry

router = APIRouter(prefix="/api/v1/equipment", tags=["equipment"])

DEFAULT_SCAN_PORTS = "22,23,80,443,161,445,3389,8080"


@router.get("/options")
def equipment_options(_: User = Depends(require_permission("read"))):
    """Real capabilities of this deployment, so the UI never promises what cannot run."""
    return {
        "vendors": ["auto", *sorted(ADAPTERS.keys())],
        "ssh_key_configured": bool(os.environ.get("BACKUP_SSH_KEY")) and os.path.isfile(os.environ.get("BACKUP_SSH_KEY", "")),
        "ssh_client_available": bool(next((t["available"] for t in tool_registry.status() if t["name"] == "ssh_config_read"), False)),
        "default_scan_ports": DEFAULT_SCAN_PORTS,
        "modes": {"observation": "passif uniquement", "audit": "scan + collecte SSH", "remediation": "restauration approuvée"},
    }


def _step_error(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, AppError):
        return {"status": "denied" if exc.status_code in (401, 403) else "error", "error": exc.message, "context": exc.context}
    return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}


@router.get("/credentials")
def list_credentials_endpoint(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Credential names and kinds only - encrypted payloads are never returned."""
    from backend.equipment.credentials import list_credentials

    return list_credentials(db)


@router.post("/credentials", status_code=201)
def create_credential_endpoint(
    body: CredentialCreate,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.equipment.credentials import store_credential

    return store_credential(db, name=body.name, kind=body.kind, payload=body.payload, actor=actor.username)


@router.delete("/credentials/{credential_id}", status_code=204)
def delete_credential_endpoint(
    credential_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.equipment.credentials import delete_credential

    delete_credential(db, credential_id, actor.username)


@router.post("/{host_id}/connections", status_code=201)
def create_connection_endpoint(
    host_id: str,
    body: ConnectionCreate,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.equipment.service import create_connection

    return create_connection(
        db,
        host_id,
        protocol=body.protocol,
        config=body.config,
        credential_payload=body.credential.payload if body.credential else None,
        credential_name=body.credential.name if body.credential else None,
        credential_id=body.credential_id,
        actor=actor.username,
    )


@router.get("/{host_id}/connections")
def list_connections_endpoint(
    host_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.equipment.service import list_connections

    return list_connections(db, host_id)


@router.delete("/{host_id}/connections/{connection_id}", status_code=204)
def delete_connection_endpoint(
    host_id: str,
    connection_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.equipment.service import delete_connection

    delete_connection(db, host_id, connection_id, actor.username)


@router.post("/{host_id}/connections/{connection_id}/test")
def test_connection_endpoint(
    host_id: str,
    connection_id: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.equipment.service import test_connection

    return test_connection(db, host_id, connection_id, actor.username)


@router.post("/onboard")
def onboard_equipment(
    body: EquipmentOnboard,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    ips = assert_authorized_target(body.target, db=db)
    if len(ips) != 1:
        raise ValidationError("Onboarding requires exactly one IP address", {"target": body.target, "count": len(ips)})
    ip = ips[0]
    if body.vendor != "auto" and body.vendor not in ADAPTERS:
        raise ValidationError("Unknown vendor adapter", {"vendor": body.vendor, "available": ["auto", *sorted(ADAPTERS)]})

    guard = PolicyGuard()
    host, is_new = upsert_host(db, {"ip": ip, "status": "unknown", "discovery_source": "manual_onboarding"}, guard=guard, actor=actor.username)

    out: dict[str, Any] = {
        "host": {"id": host.id, "ip": host.ip, "is_new": is_new, "status": host.status},
        "scan": None,
        "backup": None,
        "improvements": None,
    }

    # 1) Scan of the equipment within the authorized range
    try:
        scan = ScannerEngine(guard).scan(db, target=ip, ports=body.scan_ports, tool="auto", actor=actor.username)
        out["scan"] = {"status": "ok", **scan}
    except (AppError, ValueError) as exc:
        out["scan"] = _step_error(exc)

    # Honest reachability measurement after the scan
    ping = tool_registry.execute("local_icmp_latency", {"target": ip, "count": 1}, actor=actor.username, db=db)
    db.refresh(host)
    host.status = "up" if ping.status == "ok" and ping.parsed.get("reachable") else "down"
    # The internal scan may upsert the same host: keep the manual onboarding origin authoritative.
    host.discovery_source = "manual_onboarding"
    db.commit()
    out["host"]["status"] = host.status

    # 2) Configuration collection over SSH (key-based only, never a password from the UI)
    try:
        backup = BackupService(guard).collect(
            db,
            host_id=host.id,
            vendor=body.vendor,
            protocol="ssh",
            username=body.username,
            config_type=body.config_type,
            port=body.port,
            actor=actor.username,
        )
        out["backup"] = backup
    except (AppError, ValueError) as exc:
        out["backup"] = _step_error(exc)

    # 3) Improvement proposals derived from real findings/weak settings
    try:
        generated = generate_recommendations(db)
        findings = db.query(Finding).filter(Finding.host_id == host.id).all()
        finding_ids = [f.id for f in findings]
        recs = (
            db.query(Recommendation).filter(Recommendation.finding_id.in_(finding_ids)).all()
            if finding_ids
            else []
        )
        out["improvements"] = {
            "status": "ok",
            "recommendations_created": generated["created"],
            "weak_settings": [
                {"id": f.id, "title": f.title, "severity": f.severity, "detail": (f.evidence or {}).get("proof", ""), "status": f.status}
                for f in findings
                if f.source == "config_audit"
            ],
            "items": [
                {
                    "id": r.id,
                    "priority": r.priority,
                    "title": r.title,
                    "solution": r.solution,
                    "potential_impact": r.potential_impact,
                    "rollback_procedure": r.rollback_procedure,
                    "approved": r.approved,
                }
                for r in recs
            ],
        }
    except (AppError, ValueError) as exc:
        out["improvements"] = _step_error(exc)

    record_audit(db, actor.username, "equipment.onboard", host.id, details={"ip": ip, "vendor": body.vendor, "scan": (out["scan"] or {}).get("status"), "backup": (out["backup"] or {}).get("status")})
    return out
