"""SBOM analysis: component -> CVE matching with honest evidence levels.

A name+version match is never presented as an exploitable vulnerability: the
finding records its basis and confidence, and components without a version are
counted, not confirmed.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import CVE, SBOM, SBOMFinding, SoftwareComponent
from backend.vulnerabilities.correlator import severity_from_cvss, version_matches


def analyze_sbom(db: Session, sbom_id: str) -> dict[str, Any]:
    sbom = db.get(SBOM, sbom_id)
    if sbom is None:
        raise NotFound("SBOM not found", {"sbom_id": sbom_id})
    components = db.query(SoftwareComponent).filter(SoftwareComponent.sbom_id == sbom_id).all()
    cves = db.query(CVE).all()

    # Idempotent: a re-analysis replaces the previous findings.
    db.query(SBOMFinding).filter(SBOMFinding.sbom_id == sbom_id).delete(synchronize_session=False)
    db.commit()

    vulnerable = 0
    patches = 0
    without_version = 0
    for component in components:
        product = (component.name or "").lower()
        if not product or (component.version or "unknown").lower() == "unknown":
            without_version += 1
            continue
        for cve in cves:
            cpe_hit = any(product in (cpe or "").lower() for cpe in (cve.affected_cpe or []))
            if not cpe_hit:
                continue
            if not version_matches(component.version, cve.affected_versions or [], component.cpe):
                continue
            db.add(
                SBOMFinding(
                    sbom_id=sbom.id,
                    component_id=component.id,
                    cve_id=cve.cve_id,
                    kind="vulnerable",
                    severity=severity_from_cvss(cve.cvss_score),
                    details={
                        "component": f"{component.name} {component.version}",
                        "basis": "cpe+version_match",
                        "confidence": 0.5,
                        "cvss": cve.cvss_score,
                        "epss": cve.epss_score,
                        "kev": bool(cve.kev),
                        "confirmed": False,
                    },
                )
            )
            vulnerable += 1
            if cve.fixed_versions:
                db.add(
                    SBOMFinding(
                        sbom_id=sbom.id,
                        component_id=component.id,
                        cve_id=cve.cve_id,
                        kind="patch_available",
                        severity=severity_from_cvss(cve.cvss_score),
                        details={"component": f"{component.name} {component.version}", "fixed_versions": cve.fixed_versions[:10]},
                    )
                )
                patches += 1
    db.commit()
    return {
        "sbom_id": sbom.id,
        "components": len(components),
        "cves_in_db": len(cves),
        "vulnerable_findings": vulnerable,
        "patch_findings": patches,
        "components_without_version": without_version,
        "abandoned_dependencies": "non déterminé (aucune source de dates de publication disponible)",
        "note": "Une correspondance nom+version n'est jamais une confirmation d'exploitabilité ; vérifier la version réellement installée.",
    }
