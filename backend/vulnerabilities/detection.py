"""Vulnerability detection over the real inventory and aggregated summary.

The scan endpoint performs NO network action: it correlates the persisted
inventory (hosts, services, versions) with the local CVE database.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import CVE, Finding, Host, Service
from backend.network.ip_utils import assert_authorized_target
from backend.security.policy import PolicyGuard
from backend.vulnerabilities.correlator import correlate


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def scan_vulnerabilities(
    db: Session,
    *,
    target: str | None = None,
    host_id: str | None = None,
    actor: str = "system",
) -> dict[str, Any]:
    query = db.query(Host)
    scope_note = "inventaire complet"
    if target:
        ips = assert_authorized_target(target, db=db)
        query = query.filter(Host.ip.in_(ips))
        scope_note = f"cible {target}"
    if host_id:
        host = db.get(Host, host_id)
        if host is None:
            raise NotFound("Host not found", {"host_id": host_id})
        PolicyGuard().assert_target_authorized(host.ip, db=db)
        query = query.filter(Host.id == host_id)
        scope_note = f"hôte {host.ip}"

    hosts = query.all()
    host_ids = [h.id for h in hosts]
    services = db.query(Service).filter(Service.host_id.in_(host_ids)).all() if host_ids else []
    cves_in_db = db.query(CVE).count()
    correlation = correlate(db)
    findings = db.query(Finding).filter(Finding.host_id.in_(host_ids)).all() if host_ids else []

    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_status[finding.status] = by_status.get(finding.status, 0) + 1

    return {
        "target": target,
        "host_id": host_id,
        "scope": scope_note,
        "hosts": len(hosts),
        "services": len(services),
        "cves_in_db": cves_in_db,
        "correlation": correlation,
        "findings": len(findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "note": "Détection sur l'inventaire existant : aucune action réseau n'est exécutée par cet endpoint.",
        "actor": actor,
    }


def vulnerability_summary(db: Session) -> dict[str, Any]:
    findings = db.query(Finding).all()
    hosts = {h.id: h.ip for h in db.query(Host).all()}
    statuses = ("potential", "unverified", "confirmed", "false_positive", "accepted_risk", "remediated")
    by_status = {status: sum(1 for f in findings if f.status == status) for status in statuses}
    by_severity: dict[str, int] = {}
    by_host: dict[str, dict[str, Any]] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        key = finding.host_id or "unknown"
        entry = by_host.setdefault(key, {"host_id": key, "ip": hosts.get(key, "?"), "count": 0, "critical": 0, "kev": 0})
        entry["count"] += 1
        if finding.severity == "critical":
            entry["critical"] += 1
        if finding.kev:
            entry["kev"] += 1
    latest_cve = db.query(CVE).order_by(CVE.source_fetched_at.desc()).first()
    fetched = _utc(latest_cve.source_fetched_at) if latest_cve else None
    age_days = (datetime.now(timezone.utc) - fetched).days if fetched else None
    return {
        "total": len(findings),
        "by_status": by_status,
        "by_severity": by_severity,
        "by_host": sorted(by_host.values(), key=lambda h: -h["count"])[:20],
        "kev_total": sum(1 for f in findings if f.kev),
        "needs_review": by_status["potential"] + by_status["unverified"],
        "accepted_risk": by_status["accepted_risk"],
        "remediated": by_status["remediated"],
        "data_freshness": {
            "latest_cve_fetch": fetched.isoformat() if fetched else None,
            "age_days": age_days,
            "stale": age_days is None or age_days > 7,
            "note": "Une base CVE ancienne est signalée : elle n'est jamais présentée comme actuelle.",
        },
    }
