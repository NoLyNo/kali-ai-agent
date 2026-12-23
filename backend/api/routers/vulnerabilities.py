"""Vulnerability findings, CVE intelligence and remediation recommendations."""

from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.schemas import CVEImport, CVESyncRequest, FindingStatusUpdate, VulnerabilityScanRequest
from backend.core.errors import NotFound, ValidationError
from backend.database.base import get_db
from backend.database.models import CVE, Recommendation, User
from backend.database.repository import get_or_404, list_all
from backend.recommendations.engine import approve_recommendation, generate_recommendations
from backend.security.audit import record_audit
from backend.security.rbac import require_permission
from backend.vulnerabilities.correlator import correlate, set_finding_status
from backend.vulnerabilities.feeds import import_cves, sync_cisa_kev, sync_epss, sync_nvd

router = APIRouter(prefix="/api/v1", tags=["vulnerabilities"])


@router.get("/vulnerabilities")
def get_findings(
    limit: int = 200,
    offset: int = 0,
    status: str | None = None,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import Finding, Host

    query = db.query(Finding, Host.ip).outerjoin(Host, Finding.host_id == Host.id)
    if status:
        query = query.filter(Finding.status == status)
    rows = query.order_by(Finding.cvss_score.desc()).limit(limit).offset(offset).all()
    return [
        {
            "id": f.id,
            "host_id": f.host_id,
            "ip": ip,
            "service_id": f.service_id,
            "cve_id": f.cve_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "cvss_score": f.cvss_score,
            "epss_score": f.epss_score,
            "kev": f.kev,
            "status": f.status,
            "detected_version": f.detected_version,
            "affected_versions": f.affected_versions,
            "source": f.source,
            "evidence": f.evidence,
            "recommended_fix": f.recommended_fix,
            "verified_by": f.verified_by,
            "verified_at": f.verified_at,
            "created_at": f.created_at,
        }
        for f, ip in rows
    ]


@router.patch("/vulnerabilities/{finding_id}/status")
def update_finding_status(
    finding_id: str,
    body: FindingStatusUpdate,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    finding = set_finding_status(db, finding_id, body.status, body.evidence, actor.username, body.note)
    return {"id": finding.id, "status": finding.status, "verified_by": finding.verified_by}


@router.post("/vulnerabilities/correlate")
def run_correlation(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    out = correlate(db)
    out["recommendations"] = generate_recommendations(db)
    record_audit(db, actor.username, "vulnerabilities.correlate")
    return out


@router.post("/vulnerabilities/scan")
def run_vulnerability_scan(
    body: VulnerabilityScanRequest,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    """Detection over the persisted inventory (no network action)."""
    from backend.vulnerabilities.detection import scan_vulnerabilities

    out = scan_vulnerabilities(db, target=body.target, host_id=body.host_id, actor=actor.username)
    record_audit(db, actor.username, "vulnerabilities.scan", details={"target": body.target, "host_id": body.host_id, "findings": out["findings"]})
    return out


@router.get("/vulnerabilities/prioritized")
def get_prioritized_findings(
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Multi-factor priority score, justified factor by factor."""
    from backend.vulnerabilities.risk import prioritize_findings

    return prioritize_findings(db, limit)


@router.get("/vulnerabilities/summary")
def get_vulnerability_summary(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.vulnerabilities.detection import vulnerability_summary

    return vulnerability_summary(db)


@router.get("/cves")
def get_cves(
    limit: int = 200,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, CVE, limit=limit, offset=offset)


@router.get("/cves/search")
def search_cve_records(
    q: str | None = None,
    product: str | None = None,
    cpe: str | None = None,
    severity: str | None = None,
    kev: bool | None = None,
    published_after: date | None = None,
    published_before: date | None = None,
    limit: int = 50,
    offset: int = 0,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Advanced CVE search in the local synchronized database."""
    from backend.vulnerabilities.search import search_cves

    return search_cves(
        db,
        q=q,
        product=product,
        cpe=cpe,
        severity=severity,
        kev=kev,
        published_after=published_after,
        published_before=published_before,
        limit=limit,
        offset=offset,
    )


@router.get("/cves/sources/status")
def cve_sources_status(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Freshness and health of every CVE source (stale sources are flagged)."""
    from backend.vulnerabilities.sources.base import source_status

    return source_status(db)


@router.get("/cves/{cve_id}")
def get_cve_record(
    cve_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.vulnerabilities.search import get_cve

    return get_cve(db, cve_id)


@router.post("/cves/import")
def import_cve_feed(
    body: CVEImport,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    result = import_cves(db, body.cves)
    record_audit(db, actor.username, "cves.import", details={"imported": result["imported"]})
    return result


@router.post("/cves/sync")
def sync_cve_feeds(
    body: CVESyncRequest,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    known = {"cisa_kev", "epss", "nvd", "cve_org", "osv", "vendor_bulletin"}
    unknown = sorted(set(body.feeds) - known)
    if unknown:
        raise ValidationError("Unknown CVE feed", {"feeds": unknown, "available": sorted(known)})
    out = {}
    if "cisa_kev" in body.feeds:
        out["cisa_kev"] = sync_cisa_kev(db)
    if "epss" in body.feeds:
        out["epss"] = sync_epss(db)
    if "nvd" in body.feeds:
        out["nvd"] = sync_nvd(db, keyword=body.keyword, max_results=body.max_results)
    if "cve_org" in body.feeds:
        from backend.vulnerabilities.sources.cve_org import sync_cve_org

        out["cve_org"] = sync_cve_org(db, body.cve_ids)
    if "osv" in body.feeds:
        from backend.vulnerabilities.sources.osv import sync_osv

        out["osv"] = sync_osv(db, body.package or {})
    if "vendor_bulletin" in body.feeds:
        from backend.vulnerabilities.sources.vendor_bulletins import sync_vendor_bulletins

        out["vendor_bulletin"] = sync_vendor_bulletins(db, body.bulletins)
    record_audit(db, actor.username, "cves.sync", details={"feeds": body.feeds})
    return out


@router.get("/vulnerabilities/{finding_id}/history")
def get_finding_history(
    finding_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Real decision history from the append-only audit journal."""
    from backend.database.models import AuditLog, Finding

    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        raise NotFound("Finding not found", {"finding_id": finding_id})
    entries = (
        db.query(AuditLog)
        .filter(AuditLog.target == finding_id)
        .order_by(AuditLog.created_at.asc())
        .all()
    )
    return {
        "finding_id": finding.id,
        "current": {"status": finding.status, "severity": finding.severity, "verified_by": finding.verified_by, "verified_at": finding.verified_at},
        "history": [
            {"at": e.created_at, "actor": e.actor, "action": e.action, "outcome": e.outcome, "details": e.details}
            for e in entries
        ],
    }


@router.get("/mitre/techniques")
def get_mitre_techniques(
    q: str | None = None,
    _: User = Depends(require_permission("read")),
):
    """Curated MITRE ATT&CK labels used by this platform (descriptive metadata)."""
    from backend.knowledge.mitre import catalog

    return {"techniques": catalog(q), "note": "Sous-ensemble pertinent pour les observations réelles de la plateforme."}


@router.get("/recommendations")
def get_recommendations(
    limit: int = 200,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, Recommendation, limit=limit)


@router.post("/recommendations/{rec_id}/approve")
def approve_recommendation_endpoint(
    rec_id: str,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    rec = approve_recommendation(db, rec_id, actor.username)
    return {"id": rec.id, "approved": rec.approved, "approved_by": rec.approved_by}
