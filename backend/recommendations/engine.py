"""Structured remediation plans with risk, priority, impact and rollback."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Forbidden
from backend.core.events import event_bus
from backend.database.models import Finding, Recommendation
from backend.security.audit import record_audit
from backend.vulnerabilities.correlator import severity_from_cvss

PRIORITY_BY_SEVERITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}


def _plan_for(finding: Finding) -> dict[str, Any]:
    cve = f" ({finding.cve_id})" if finding.cve_id else ""
    kev = finding.kev
    priority = PRIORITY_BY_SEVERITY.get(finding.severity, "P5")
    if kev and priority not in ("P1", "P2"):
        priority = "P2"
    out: dict[str, Any] = {
        "finding_id": finding.id,
        "title": f"Remédiation: {finding.title}",
        "risk": (
            f"Exposition {finding.severity} sur le service détecté{kev and ' avec exploitation connue (CISA KEV)' or ''}. "
            f"Statut de vérification: {finding.status}. "
            "Une correspondance de bannière ne constitue pas une preuve d'exploitabilité."
        ),
        "severity": finding.severity,
        "priority": priority,
        "solution": (
            f"Vérifier la version exacte{kev and ' en priorité immédiate' or ''}, confirmer l'applicabilité de {finding.cve_id or 'la vulnérabilité'} "
            "puis appliquer le correctif officiel du constructeur ou restreindre l'accès au service."
        ),
        "technical_procedure": (
            "1. Confirmer la version et la configuration réelle via une source autorisée (SSH/SNMP/scan validé).\n"
            "2. Consulter le bulletin constructeur et le correctif correspondant.\n"
            f"3. Sauvegarder la configuration courante{cve} avant toute modification.\n"
            "4. Appliquer le correctif ou une règle de filtrage compensatoire pendant une fenêtre de maintenance.\n"
            "5. Re-scanner et comparer les configurations avant/après.\n"
            "6. Clôturer le finding avec la preuve de vérification."
        ),
        "potential_impact": (
            "Interruption temporaire du service, redémarrage requis ou incompatibilité de version. "
            "Une modification non testée peut altérer la disponibilité de l'équipement."
        ),
        "rollback_procedure": (
            "1. Restaurer la configuration sauvegardée via la procédure validée (fichier chiffré, hash SHA-256 vérifié, approbation admin).\n"
            "2. Revenir à la version logicielle précédente si un correctif a été appliqué.\n"
            "3. Vérifier la disponibilité et rejouer les tests de connectivité."
        ),
        "sources": ([f"CVE {finding.cve_id}"] if finding.cve_id else []) + ([finding.source] if finding.source else []) + ["CISA KEV" if kev else None],
        "approval_required": True,
    }
    out["sources"] = [s for s in out["sources"] if s]
    return out


def generate_recommendations(db: Session) -> dict[str, Any]:
    findings = db.query(Finding).filter(Finding.status != "false_positive").all()
    created = 0
    for finding in findings:
        existing = db.query(Recommendation).filter(Recommendation.finding_id == finding.id).first()
        if existing:
            existing.severity = finding.severity
            existing.priority = PRIORITY_BY_SEVERITY.get(finding.severity, "P5")
            continue
        plan = _plan_for(finding)
        plan["sources"] = [s for s in plan["sources"] if s]
        db.add(Recommendation(**plan))
        created += 1
    db.commit()
    event_bus.emit_sync("recommendations.generated", {"created": created})
    return {"created": created, "total_findings": len(findings)}


def approve_recommendation(db: Session, rec_id: str, actor: str) -> Recommendation:
    rec = db.get(Recommendation, rec_id)
    if rec is None:
        raise ValueError("Recommendation not found")
    rec.approved = True
    rec.approved_by = actor
    db.commit()
    db.refresh(rec)
    record_audit(db, actor, "recommendation.approved", rec_id, details={"title": rec.title})
    return rec
