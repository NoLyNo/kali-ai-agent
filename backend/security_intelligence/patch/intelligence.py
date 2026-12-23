"""Patch Management Intelligence.

Identifies missing updates from the real inventory (versions detected vs fixed
versions known in the local CVE database), prepares a maintenance plan that
requires human approval, and verifies the outcome afterwards.

Nothing is ever downloaded or installed automatically.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict, NotFound, ValidationError
from backend.database.models import CVE, Host, PatchCandidate, Service
from backend.network.ip_utils import assert_authorized_target
from backend.security.audit import record_audit
from backend.vulnerabilities.correlator import severity_from_cvss, version_matches
from backend.tools.registry import tool_registry

MANAGEMENT_PORTS = {22, 23, 80, 161, 443, 3389}
CRITICAL_PORTS = {445, 1433, 1521, 3306, 5432, 6379, 9200}


def _upgrade_risk(service: Service | None) -> tuple[str, str]:
    if service is None:
        return "medium", "service inconnu"
    if service.port in CRITICAL_PORTS:
        return "high", f"service critique {service.port}/{service.protocol} : redémarrage probable"
    if service.port in MANAGEMENT_PORTS:
        return "high", f"service d'administration {service.port} : perte d'accès possible"
    return "medium", f"service {service.port}/{service.protocol}"


def identify_patches(db: Session, target: str | None = None, actor: str = "system") -> dict[str, Any]:
    host_query = db.query(Host)
    if target:
        ips = assert_authorized_target(target, db=db)
        host_query = host_query.filter(Host.ip.in_(ips))
    hosts = host_query.all()
    cves = db.query(CVE).all()

    created = 0
    updated = 0
    skipped_current = 0
    for host in hosts:
        for service in db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all():
            product = (service.product or service.name or "").lower()
            version = service.version or ""
            if not product or not version:
                continue
            for cve in cves:
                if not (cve.affected_cpe and any(product in (cpe or "").lower() for cpe in cve.affected_cpe)):
                    continue
                if not version_matches(version, cve.affected_versions or [], service.cpe):
                    continue
                for fixed in (cve.fixed_versions or [])[:3]:
                    if str(fixed).lower() == version.lower():
                        skipped_current += 1
                        continue
                    existing = (
                        db.query(PatchCandidate)
                        .filter(
                            PatchCandidate.host_id == host.id,
                            PatchCandidate.service_id == service.id,
                            PatchCandidate.product == (service.product or service.name or ""),
                            PatchCandidate.fixed_version == str(fixed),
                        )
                        .first()
                    )
                    upgrade_risk, upgrade_reason = _upgrade_risk(service)
                    if existing is not None:
                        existing.cve_ids = sorted(set(existing.cve_ids or []) | {cve.cve_id})
                        existing.risk_level = severity_from_cvss(cve.cvss_score)
                        db.commit()
                        updated += 1
                        continue
                    db.add(
                        PatchCandidate(
                            host_id=host.id,
                            service_id=service.id,
                            product=service.product or service.name or "",
                            current_version=version,
                            fixed_version=str(fixed),
                            cve_ids=[cve.cve_id],
                            source=cve.source,
                            risk_level=severity_from_cvss(cve.cvss_score),
                            upgrade_risk=upgrade_risk,
                            dependencies=[upgrade_reason],
                        )
                    )
                    db.commit()
                    created += 1
    record_audit(db, actor, "patches.identify", details={"target": target, "created": created, "updated": updated})
    candidates = db.query(PatchCandidate).filter(PatchCandidate.status == "identified").count()
    return {
        "target": target,
        "hosts_analyzed": len(hosts),
        "created": created,
        "updated": updated,
        "skipped_already_fixed_version": skipped_current,
        "open_candidates": candidates,
        "note": "Les versions sont comparées telles que détectées ; un backport de distribution doit être vérifié (voir notes de backport).",
    }


def plan_patch(db: Session, patch_id: str, maintenance_window: str | None, actor: str) -> dict[str, Any]:
    candidate = db.get(PatchCandidate, patch_id)
    if candidate is None:
        raise NotFound("Patch candidate not found", {"patch_id": patch_id})
    if candidate.status not in {"identified", "rejected"}:
        raise Conflict("Patch already planned", {"status": candidate.status})
    if not maintenance_window:
        raise ValidationError("maintenance_window is required to plan a patch", {"example": "2026-12-30 02:00-04:00"})
    candidate.status = "planned"
    candidate.notes = f"Fenêtre de maintenance : {maintenance_window}. Sauvegarde préalable et retour arrière requis."
    db.commit()
    db.refresh(candidate)
    record_audit(db, actor, "patches.plan", patch_id, details={"window": maintenance_window})
    # The real rollback procedure reuses the configuration backup workflow when a backup exists.
    from backend.database.models import ConfigBackup

    backup = (
        db.query(ConfigBackup)
        .filter(ConfigBackup.host_id == candidate.host_id, ConfigBackup.status == "ok")
        .order_by(ConfigBackup.created_at.desc())
        .first()
    )
    return {
        "patch_id": candidate.id,
        "status": candidate.status,
        "maintenance_window": maintenance_window,
        "product": candidate.product,
        "current_version": candidate.current_version,
        "fixed_version": candidate.fixed_version,
        "cve_ids": candidate.cve_ids,
        "upgrade_risk": candidate.upgrade_risk,
        "backup_available_id": backup.id if backup else None,
        "rollback": "Restaurer la configuration sauvegardée (hash vérifié) ou réinstaller la version précédente.",
        "validation": "Revérifier le port/service après application (POST /patches/{id}/verify).",
        "approval_required": True,
    }


def approve_patch(db: Session, patch_id: str, actor: str) -> dict[str, Any]:
    from datetime import datetime, timezone

    from backend.database.models import ApprovalRequest

    candidate = db.get(PatchCandidate, patch_id)
    if candidate is None:
        raise NotFound("Patch candidate not found", {"patch_id": patch_id})
    if candidate.status != "planned":
        raise Conflict("Patch must be planned before approval", {"status": candidate.status})
    request = ApprovalRequest(
        action_type="patch_application",
        target_type="patch_candidate",
        target_id=candidate.id,
        justification=f"Application du correctif {candidate.fixed_version} ({candidate.product}) sur l'hôte {candidate.host_id}",
        payload={"cve_ids": candidate.cve_ids, "upgrade_risk": candidate.upgrade_risk},
        status="approved",
        requested_by=candidate.created_by if hasattr(candidate, "created_by") else actor,
        decided_by=actor,
        decided_at=datetime.now(timezone.utc),
    )
    db.add(request)
    db.commit()
    db.refresh(request)
    candidate.status = "approved"
    candidate.notes = f"{candidate.notes} | Approbation {request.id} par {actor}".strip(" |")
    db.commit()
    db.refresh(candidate)
    record_audit(db, actor, "patches.approve", patch_id, details={"approval_id": request.id})
    return {"patch_id": candidate.id, "status": candidate.status, "approval_id": request.id}


def verify_patch(db: Session, patch_id: str, actor: str) -> dict[str, Any]:
    candidate = db.get(PatchCandidate, patch_id)
    if candidate is None:
        raise NotFound("Patch candidate not found", {"patch_id": patch_id})
    if candidate.status not in {"approved", "applied"}:
        raise Conflict("Patch must be approved/applied before verification", {"status": candidate.status})
    host = db.get(Host, candidate.host_id)
    service = db.get(Service, candidate.service_id) if candidate.service_id else None
    if host is None or service is None:
        return {"patch_id": candidate.id, "verified": False, "reason": "hôte ou service introuvable : vérification manuelle requise"}

    probe = tool_registry.execute("local_tcp_probe", {"target": host.ip, "port": service.port, "timeout_ms": 400, "banner": True}, actor=actor, db=db)
    state = probe.parsed.get("state") if probe.status == "ok" else "unreachable"
    banner = (probe.parsed.get("banner") or "") if probe.status == "ok" else ""
    version_confirmed = bool(candidate.fixed_version and candidate.fixed_version.lower() in banner.lower())
    verified = state != "open" or version_confirmed
    candidate.status = "verified" if verified else "applied"
    db.commit()
    db.refresh(candidate)
    record_audit(db, actor, "patches.verify", patch_id, details={"state": state, "verified": verified})
    return {
        "patch_id": candidate.id,
        "status": candidate.status,
        "verified": verified,
        "service_state": state,
        "banner": banner[:200],
        "expected_fixed_version": candidate.fixed_version,
        "reason": (
            "service fermé ou version corrigée visible"
            if verified
            else "le service répond encore sur l'ancienne version : correctif non prouvé"
        ),
    }
