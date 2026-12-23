"""Attack surface analysis over the real inventory (authorized scope only).

Findings are observations of exposure with a reduction proposal. Nothing is
changed automatically: any mitigation goes through the approved configuration
workflow.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import BACKUP_DIR
from backend.database.models import AttackSurfaceFinding, ConfigBackup, Host, Service
from backend.network.ip_utils import assert_authorized_target
from backend.security.secrets import read_encrypted

ADMIN_PORTS: dict[int, str] = {22: "medium", 23: "critical", 80: "medium", 443: "low", 161: "medium", 3389: "high", 5900: "high"}
LEGACY_INSECURE: dict[int, str] = {21: "high", 23: "critical", 69: "medium", 111: "medium", 512: "high", 513: "high", 514: "high"}


def is_public_ip(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _upsert(db: Session, host_id: str, kind: str, port: int | None, protocol: str, severity: str, evidence: dict, recommendation: str) -> AttackSurfaceFinding:
    existing = (
        db.query(AttackSurfaceFinding)
        .filter(
            AttackSurfaceFinding.host_id == host_id,
            AttackSurfaceFinding.kind == kind,
            AttackSurfaceFinding.port == port,
            AttackSurfaceFinding.protocol == protocol,
        )
        .first()
    )
    if existing is not None:
        existing.severity = severity
        existing.evidence = evidence
        existing.recommendation = recommendation
        db.commit()
        db.refresh(existing)
        return existing
    finding = AttackSurfaceFinding(
        host_id=host_id,
        kind=kind,
        port=port,
        protocol=protocol,
        severity=severity,
        evidence=evidence,
        recommendation=recommendation,
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding


def analyze_attack_surface(db: Session, target: str | None = None, actor: str = "system") -> dict[str, Any]:
    query = db.query(Host)
    if target:
        ips = assert_authorized_target(target, db=db)
        query = query.filter(Host.ip.in_(ips))
    hosts = query.all()

    findings: list[AttackSurfaceFinding] = []
    not_determined = ["exposition entre VLAN (aucune donnée VLAN/ACL exploitable)"]
    for host in hosts:
        services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()
        public = is_public_ip(host.ip)
        for service in services:
            if service.port in ADMIN_PORTS:
                findings.append(
                    _upsert(
                        db, host.id, "management_interface", service.port, service.protocol, ADMIN_PORTS[service.port],
                        {"ip": host.ip, "port": service.port, "service": service.name},
                        f"Restreindre l'accès à l'interface d'administration {service.port} (ACL / VLAN de management).",
                    )
                )
            if service.port in LEGACY_INSECURE:
                findings.append(
                    _upsert(
                        db, host.id, "unnecessary_service", service.port, service.protocol, LEGACY_INSECURE[service.port],
                        {"ip": host.ip, "port": service.port, "service": service.name},
                        "Désactiver le service s'il est inutile ou le remplacer par un équivalent chiffré.",
                    )
                )
            if public:
                findings.append(
                    _upsert(
                        db, host.id, "internet_exposed", service.port, service.protocol, "high",
                        {"ip": host.ip, "port": service.port, "public_address": True},
                        "Filtrer l'exposition Internet ou placer le service en DMZ.",
                    )
                )

        backup = (
            db.query(ConfigBackup)
            .filter(ConfigBackup.host_id == host.id, ConfigBackup.status == "ok")
            .order_by(ConfigBackup.created_at.desc())
            .first()
        )
        if backup is not None:
            try:
                text = read_encrypted(BACKUP_DIR / backup.encrypted_path).decode("utf-8", errors="replace")
            except (ValueError, OSError):
                text = ""
            lowered = text.lower()
            markers = []
            if "ip http server" in lowered:
                markers.append("interface web HTTP en clair (ip http server)")
            if "transport input telnet" in lowered:
                markers.append("Telnet autorisé sur les lignes d'administration")
            if "snmp-server community public" in lowered:
                markers.append("communauté SNMP publique")
            if markers:
                findings.append(
                    _upsert(
                        db, host.id, "weak_admin", None, "tcp", "high",
                        {"ip": host.ip, "backup_id": backup.id, "markers": markers},
                        "Renforcer les interfaces d'administration (HTTPS, SSHv2, SNMPv3).",
                    )
                )

    by_kind: dict[str, int] = {}
    for finding in findings:
        by_kind[finding.kind] = by_kind.get(finding.kind, 0) + 1
    return {
        "target": target,
        "hosts_analyzed": len(hosts),
        "findings": len(findings),
        "by_kind": by_kind,
        "not_determined": not_determined,
        "note": "Constats d'exposition observés ; aucun changement n'a été appliqué.",
        "actor": actor,
    }
