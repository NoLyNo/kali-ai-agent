"""Real CVE intelligence ingestion: NVD, CISA KEV, EPSS and offline JSON imports."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.logging import get_logger
from backend.database.models import CVE
from backend.security.validation import validate_cve_id

log = get_logger("cve_feeds")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def upsert_cve(db: Session, record: dict[str, Any]) -> CVE:
    cve_id = validate_cve_id(str(record.get("cve_id") or record.get("id") or ""))
    cve = db.get(CVE, cve_id)
    if cve is None:
        cve = CVE(cve_id=cve_id)
        db.add(cve)
    for attr in ("description", "cvss_score", "cvss_vector", "epss_score", "kev", "affected_cpe", "affected_versions", "fixed_versions", "reference_urls", "source"):
        if record.get(attr) is not None:
            setattr(cve, attr, record[attr])
    cve.source_fetched_at = datetime.now(timezone.utc)
    if record.get("published"):
        cve.published = _parse_dt(str(record["published"]))
    if record.get("last_modified"):
        cve.last_modified = _parse_dt(str(record["last_modified"]))
    db.commit()
    db.refresh(cve)
    return cve


def import_cves(db: Session, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Import structured CVE records from an offline/authorized feed."""
    imported = 0
    errors: list[str] = []
    for rec in records:
        try:
            upsert_cve(db, rec)
            imported += 1
        except Exception as exc:
            errors.append(str(exc)[:200])
    return {"imported": imported, "errors": errors, "source": "offline_import"}


def sync_cisa_kev(db: Session) -> dict[str, Any]:
    settings = get_settings()
    try:
        resp = httpx.get(settings.cisa_kev_url, timeout=15.0, follow_redirects=True)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("cisa_kev_sync_failed", extra={"error": str(exc)})
        from backend.vulnerabilities.sources.base import record_sync

        record_sync(db, "kev", "error", error=str(exc))
        return {"status": "error", "source": "cisa_kev", "error": str(exc), "updated": 0}

    updated = 0
    for item in data.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", ""))
        try:
            validate_cve_id(cve_id)
        except Exception:
            continue
        cve = db.get(CVE, cve_id)
        if cve is None:
            cve = CVE(cve_id=cve_id)
            db.add(cve)
        cve.kev = True
        cve.description = cve.description or str(item.get("vulnerabilityName", ""))
        cve.source = "cisa_kev"
        updated += 1
    db.commit()
    from backend.vulnerabilities.sources.base import record_sync

    record_sync(db, "kev", "ok", items=updated)
    return {"status": "ok", "source": "cisa_kev", "updated": updated}


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            return float(data.get("baseScore", 0)) or None, data.get("vectorString")
    return None, None


def sync_nvd(db: Session, keyword: str | None = None, max_results: int = 100) -> dict[str, Any]:
    settings = get_settings()
    params: dict[str, Any] = {"resultsPerPage": min(max(1, max_results), 2000)}
    if keyword:
        params["keywordSearch"] = keyword[:80]
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    try:
        resp = httpx.get(NVD_URL, params=params, headers=headers, timeout=20.0)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("nvd_sync_failed", extra={"error": str(exc)})
        from backend.vulnerabilities.sources.base import record_sync

        record_sync(db, "nvd", "error", error=str(exc))
        return {"status": "error", "source": "nvd", "error": str(exc), "updated": 0}

    updated = 0
    for item in data.get("vulnerabilities", []):
        cve_obj = item.get("cve", {})
        cve_id = cve_obj.get("id", "")
        try:
            validate_cve_id(cve_id)
        except Exception:
            continue
        desc = next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "")
        score, vector = _extract_cvss(cve_obj.get("metrics", {}))
        cpes: list[str] = []
        for cfg in cve_obj.get("configurations", []):
            for node in cfg.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    crit = cpe_match.get("criteria")
                    if crit:
                        cpes.append(crit)
        rec = {
            "cve_id": cve_id,
            "description": desc[:5000],
            "cvss_score": score,
            "cvss_vector": vector,
            "affected_cpe": cpes[:100],
            "reference_urls": [r.get("url") for r in cve_obj.get("references", []) if r.get("url")][:20],
            "source": "nvd",
            "published": cve_obj.get("published"),
            "last_modified": cve_obj.get("lastModified"),
        }
        try:
            upsert_cve(db, rec)
            updated += 1
        except Exception:
            continue
    from backend.vulnerabilities.sources.base import record_sync

    record_sync(db, "nvd", "ok", items=updated)
    return {"status": "ok", "source": "nvd", "updated": updated}


def sync_epss(db: Session, cve_ids: list[str] | None = None) -> dict[str, Any]:
    settings = get_settings()
    params = {}
    if cve_ids:
        params["cve"] = ",".join(cve_ids[:100])
    try:
        resp = httpx.get(settings.epss_url, params=params, timeout=20.0)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("epss_sync_failed", extra={"error": str(exc)})
        from backend.vulnerabilities.sources.base import record_sync

        record_sync(db, "epss", "error", error=str(exc))
        return {"status": "error", "source": "epss", "error": str(exc), "updated": 0}
    updated = 0
    for row in data.get("data", []):
        cve_id = row.get("cve", "")
        try:
            validate_cve_id(cve_id)
        except Exception:
            continue
        cve = db.get(CVE, cve_id)
        if cve is None:
            cve = CVE(cve_id=cve_id, source="epss")
            db.add(cve)
        try:
            cve.epss_score = float(row.get("epss", 0))
        except (TypeError, ValueError):
            continue
        updated += 1
    db.commit()
    from backend.vulnerabilities.sources.base import record_sync

    record_sync(db, "epss", "ok", items=updated)
    return {"status": "ok", "source": "epss", "updated": updated}
