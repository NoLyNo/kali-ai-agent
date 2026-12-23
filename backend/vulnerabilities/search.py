"""Advanced CVE search over the locally synchronized database.

Every result states its source and the age of the data; nothing is queried live
here, so an old record is never presented as current.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import String, cast, func, or_
from sqlalchemy.orm import Session

from backend.core.errors import NotFound, ValidationError
from backend.database.models import CVE, Finding

SEVERITY_RANGES: dict[str, tuple[float, float]] = {
    "critical": (9.0, 10.01),
    "high": (7.0, 9.0),
    "medium": (4.0, 7.0),
    "low": (0.01, 4.0),
    "info": (-1.0, 0.01),
}


def _age_days(value: datetime | None) -> int | None:
    if value is None:
        return None
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return max(0, (datetime.now(timezone.utc) - aware).days)


def _serialize(cve: CVE) -> dict[str, Any]:
    return {
        "cve_id": cve.cve_id,
        "description": (cve.description or "")[:500],
        "cvss_score": cve.cvss_score,
        "cvss_vector": cve.cvss_vector,
        "epss_score": cve.epss_score,
        "kev": bool(cve.kev),
        "source": cve.source,
        "affected_cpe_count": len(cve.affected_cpe or []),
        "affected_versions": (cve.affected_versions or [])[:10],
        "reference_count": len(cve.reference_urls or []),
        "published": cve.published,
        "last_modified": cve.last_modified,
        "source_fetched_at": cve.source_fetched_at,
        "data_age_days": _age_days(cve.source_fetched_at or cve.last_modified),
    }


def search_cves(
    db: Session,
    *,
    q: str | None = None,
    product: str | None = None,
    cpe: str | None = None,
    severity: str | None = None,
    kev: bool | None = None,
    published_after: date | None = None,
    published_before: date | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    if severity is not None and severity not in SEVERITY_RANGES:
        raise ValidationError("Unknown severity", {"severity": severity, "available": sorted(SEVERITY_RANGES)})
    limit = min(max(1, limit), 200)
    offset = max(0, offset)

    query = db.query(CVE)
    if q:
        needle = f"%{q.strip().lower()}%"
        query = query.filter(or_(func.lower(CVE.cve_id).like(needle), func.lower(CVE.description).like(needle)))
    if product:
        needle = f"%{product.strip().lower()}%"
        query = query.filter(or_(func.lower(cast(CVE.affected_cpe, String)).like(needle), func.lower(CVE.description).like(needle)))
    if cpe:
        needle = f"%{cpe.strip().lower()}%"
        query = query.filter(func.lower(cast(CVE.affected_cpe, String)).like(needle))
    if severity:
        low, high = SEVERITY_RANGES[severity]
        query = query.filter(CVE.cvss_score >= low, CVE.cvss_score < high)
    if kev is not None:
        query = query.filter(CVE.kev.is_(kev))
    if published_after:
        query = query.filter(CVE.published >= datetime.combine(published_after, datetime.min.time()))
    if published_before:
        query = query.filter(CVE.published <= datetime.combine(published_before, datetime.max.time()))

    total = query.count()
    rows = query.order_by(CVE.cvss_score.desc().nullslast(), CVE.published.desc().nullslast()).limit(limit).offset(offset).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "filters": {
            "q": q,
            "product": product,
            "cpe": cpe,
            "severity": severity,
            "kev": kev,
            "published_after": published_after.isoformat() if published_after else None,
            "published_before": published_before.isoformat() if published_before else None,
        },
        "results": [_serialize(row) for row in rows],
        "note": "Résultats issus de la base locale synchronisée ; l'âge des données est indiqué par résultat.",
    }


def get_cve(db: Session, cve_id: str) -> dict[str, Any]:
    cve = db.get(CVE, cve_id.upper())
    if cve is None:
        raise NotFound("CVE not found", {"cve_id": cve_id})
    linked = db.query(Finding).filter(Finding.cve_id == cve.cve_id).count()
    return {
        "cve_id": cve.cve_id,
        "description": cve.description,
        "cvss_score": cve.cvss_score,
        "cvss_vector": cve.cvss_vector,
        "epss_score": cve.epss_score,
        "kev": bool(cve.kev),
        "affected_cpe": cve.affected_cpe or [],
        "affected_versions": cve.affected_versions or [],
        "fixed_versions": cve.fixed_versions or [],
        "reference_urls": cve.reference_urls or [],
        "source": cve.source,
        "source_fetched_at": cve.source_fetched_at,
        "published": cve.published,
        "last_modified": cve.last_modified,
        "data_age_days": _age_days(cve.source_fetched_at or cve.last_modified),
        "linked_findings": linked,
        "mitigation": "Appliquer le correctif constructeur ou restreindre l'accès au service concerné ; vérifier la version réellement installée avant toute conclusion.",
    }
