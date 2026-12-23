"""Phase 2 - Red Team, strictly non-destructive.

Discovery (arp-scan/netdiscover/fping/nmap or local tools), port/service
enumeration, optional web exposure checks (whatweb/nikto) and theoretical
attack paths deduced from real observations. Every path is stored as an
explicit HYPOTHESIS - never as a proven exploit.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import AppError
from backend.database.models import AttackPath, Finding, Host, Service
from backend.network.ip_utils import assert_authorized_target
from backend.scanners.discovery import DiscoveryEngine
from backend.scanners.scanner import DEFAULT_PORTS, ScannerEngine
from backend.security.audit import record_audit
from backend.security.policy import PolicyGuard
from backend.tools.registry import tool_registry
from backend.vulnerabilities.correlator import correlate

MAX_HOSTS = 2
WEB_PORTS = {80, 443, 8080, 8443}

# Deterministic rule set: observed port -> theoretical path + expected Blue Team detection.
PORT_RULES: dict[int, dict[str, Any]] = {
    21: {"title": "Service FTP exposé", "technique": "T1021 (Remote Services)", "hypothesis": "Tentatives d'authentification FTP (force brute ou identifiants par défaut) puis transfert de fichiers.", "detection": "Connexions FTP répétées / échecs d'authentification (règle de détection à surveiller)"},
    22: {"title": "Service SSH exposé", "technique": "T1021.004 (SSH)", "hypothesis": "Force brute d'identifiants SSH ou réutilisation de clés compromises.", "detection": "Nombre anormal de tentatives SSH, alerte hôte injoignable"},
    23: {"title": "Telnet exposé (clair)", "technique": "T1021 (Remote Services)", "hypothesis": "Capture d'identifiants en clair sur Telnet.", "detection": "Trafic Telnet en clair (capture tshark)"},
    80: {"title": "Interface web HTTP exposée", "technique": "T1190 (Exploit Public-Facing Application)", "hypothesis": "Exploitation d'une application web exposée (injection, panneau d'admin, version vulnérable).", "detection": "Résultats Nikto/WhatWeb, findings Web, anomalies de configuration"},
    443: {"title": "Interface web HTTPS exposée", "technique": "T1190 (Exploit Public-Facing Application)", "hypothesis": "Configuration TLS faible ou application vulnérable derrière HTTPS.", "detection": "Audit testssl.sh, findings critiques"},
    139: {"title": "NetBIOS exposé", "technique": "T1021.002 (SMB/Windows Admin Shares)", "hypothesis": "Énumération NetBIOS/SMB et relais d'authentification.", "detection": "Nouveaux services SMB, alertes de configuration"},
    445: {"title": "SMB exposé (445)", "technique": "T1021.002 (SMB/Windows Admin Shares)", "hypothesis": "Énumération des partages SMB, relais NTLM ou exploitation d'une version non corrigée.", "detection": "Scan de ports détecté, finding SMB, alerte nouvel hôte"},
    3306: {"title": "Base MySQL exposée", "technique": "T1190 (Exploit Public-Facing Application)", "hypothesis": "Force brute de comptes MySQL ou accès non authentifié.", "detection": "Finding de service, alerte de nouveau port"},
    3389: {"title": "RDP exposé", "technique": "T1021.001 (Remote Desktop Protocol)", "hypothesis": "Force brute RDP ou exploitation (BlueKeep-like).", "detection": "Alerte de nouveau service, échecs RDP"},
    5432: {"title": "Base PostgreSQL exposée", "technique": "T1190 (Exploit Public-Facing Application)", "hypothesis": "Accès non authentifié ou force brute PostgreSQL.", "detection": "Finding de service, alerte de nouveau port"},
    161: {"title": "SNMP exposé", "technique": "T1602 (Data from Configuration Repository)", "hypothesis": "Lecture d'informations via communauté SNMP par défaut.", "detection": "Audit de configuration, communauté publique détectée"},
}


def _upsert_path(db: Session, host_id: str, title: str, description: str, technique: str, detection: str, steps: list[str], evidence: dict[str, Any]) -> AttackPath:
    existing = db.query(AttackPath).filter(AttackPath.host_id == host_id, AttackPath.title == title).first()
    now = datetime.now(timezone.utc).isoformat()
    if existing:
        existing.evidence = {**(existing.evidence or {}), **evidence, "last_seen": now}
        db.commit()
        return existing
    path = AttackPath(
        host_id=host_id,
        title=title,
        description=description,
        technique=technique,
        detection_expected=detection,
        steps=steps,
        evidence={**evidence, "first_seen": now},
        hypothesis=True,
        purple_result="not_tested",
    )
    db.add(path)
    db.commit()
    db.refresh(path)
    return path


def _exposure_checks(db: Session, host: Host, services: list[Service], actor: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    web = [s.port for s in services if s.port in WEB_PORTS]
    if not web:
        return results
    endpoint = f"{host.ip}:{web[0]}"
    for tool, kwargs in (
        ("whatweb", {"target": endpoint}),
        ("nikto", {"target": endpoint}),
    ):
        res = tool_registry.execute(tool, kwargs, actor=actor, db=db)
        results.append({"tool": tool, "target": endpoint, "status": res.status, "error": res.error, "summary": (res.stdout or "")[:500]})
    return results


def assess_web(db: Session, target: str, actor: str = "system") -> dict[str, Any]:
    """Dedicated web exposure assessment (whatweb + nikto) on an authorized host."""
    guard = PolicyGuard()
    ips = assert_authorized_target(target, db=db, guard=guard)
    if len(ips) != 1:
        from backend.core.errors import ValidationError

        raise ValidationError("Web assessment requires exactly one IP", {"target": target, "count": len(ips)})
    ip = ips[0]
    from backend.database.models import Host

    host = db.query(Host).filter(Host.ip == ip).first()
    if host is None:
        return {"status": "no_host", "ip": ip, "note": "Hôte inconnu : lancez d'abord une découverte/scan autorisé."}
    web_services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open", Service.port.in_(WEB_PORTS)).all()
    if not web_services:
        return {"status": "no_web_service", "ip": ip, "web_ports_checked": sorted(WEB_PORTS), "note": "Aucun service web détecté sur cet hôte : lancez un scan de ports d'abord."}
    results = []
    for svc in web_services[:3]:
        endpoint = f"{ip}:{svc.port}"
        for tool in ("whatweb", "nikto"):
            res = tool_registry.execute(tool, {"target": endpoint}, actor=actor, db=db)
            results.append(
                {
                    "tool": tool,
                    "endpoint": endpoint,
                    "status": res.status,
                    "error": res.error or None,
                    "parsed": res.parsed,
                    "output_excerpt": (res.stdout or "")[:800],
                }
            )
    return {
        "status": "ok",
        "ip": ip,
        "endpoints": [f"{ip}:{s.port}" for s in web_services[:3]],
        "results": results,
        "note": "Analyse non destructive des technologies et mauvaises configurations web observées ; les outils absents sont signalés.",
    }


def run_redteam(db: Session, target: str, deep: bool = False, actor: str = "system") -> dict[str, Any]:
    guard = PolicyGuard()
    ips = assert_authorized_target(target, db=db, guard=guard)

    discovery = DiscoveryEngine(guard).discover(db, target, actor=actor)
    scan_results: list[dict[str, Any]] = []
    exposure: list[dict[str, Any]] = []

    hosts = db.query(Host).filter(Host.ip.in_(ips)).limit(MAX_HOSTS).all()
    for host in hosts:
        try:
            scan = ScannerEngine(guard).scan(db, target=host.ip, ports=DEFAULT_PORTS, tool="auto", actor=actor)
            scan_results.append({"target": host.ip, **scan})
        except (AppError, ValueError) as exc:
            scan_results.append({"target": host.ip, "status": "error", "error": getattr(exc, "message", str(exc))})
            continue
        if deep:
            services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()
            exposure.extend(_exposure_checks(db, host, services, actor))

    correlate(db)
    paths: list[AttackPath] = []
    for host in hosts:
        services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()
        for svc in services:
            rule = PORT_RULES.get(svc.port)
            if not rule:
                continue
            paths.append(
                _upsert_path(
                    db,
                    host.id,
                    f"{rule['title']} ({host.ip}:{svc.port})",
                    rule["hypothesis"],
                    rule["technique"],
                    rule["detection"],
                    [
                        f"1. Le service {svc.port}/{svc.protocol} est réellement ouvert sur {host.ip} (détecté par scan autorisé).",
                        f"2. Hypothèse : {rule['hypothesis']}",
                        "3. Vérification non destructive : interrogation de version/configuration uniquement, aucune tentative d'exploitation.",
                        "4. Confronter aux détections Blue Team avant toute conclusion.",
                    ],
                    {"port": svc.port, "protocol": svc.protocol, "service_id": svc.id, "product": svc.product, "version": svc.version},
                )
            )
        for finding in db.query(Finding).filter(Finding.host_id == host.id, Finding.status != "false_positive", Finding.severity == "critical").all():
            paths.append(
                _upsert_path(
                    db,
                    host.id,
                    f"Vulnérabilité critique corrélée: {finding.title[:120]}",
                    f"Finding critique {finding.cve_id or ''} avec statut {finding.status}. Exploitation possible sous réserve de confirmation par un outil dédié.",
                    "T1203 (Exploitation for Client Execution)",
                    "Alerte D005 (CVSS critique) et D004 (CISA KEV) attendues",
                    [
                        "1. Finding critique enregistré avec preuve de correspondance (non confirmé par exploitation).",
                        "2. Hypothèse : la vulnérabilité est exploitable si la version est réellement affectée.",
                        "3. Vérifier la version exacte et le bulletin constructeur avant toute remédiation.",
                    ],
                    {"finding_id": finding.id, "cve_id": finding.cve_id, "cvss": finding.cvss_score, "kev": finding.kev},
                )
            )

    record_audit(db, actor, "redteam.run", details={"target": target, "deep": deep, "paths": len(paths)})
    return {
        "target": target,
        "authorized_ips": len(ips),
        "discovery": {"tool_used": discovery.get("tool_used"), "hosts": discovery.get("hosts"), "attempts": discovery.get("attempts")},
        "scan": scan_results,
        "exposure": exposure,
        "attack_paths": [
            {"id": p.id, "title": p.title, "technique": p.technique, "hypothesis": p.hypothesis, "purple_result": p.purple_result}
            for p in paths
        ],
        "notice": "Les chemins d'attaque sont des HYPOTHÈSES déduites de constats réels (services ouverts, findings). Aucune exploitation n'a été tentée.",
    }
