"""OSV.dev connector: open-source vulnerabilities for one package/version."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.orm import Session

from backend.core.errors import ValidationError
from backend.core.logging import get_logger
from backend.vulnerabilities.feeds import upsert_cve
from backend.vulnerabilities.sources.base import record_sync

log = get_logger("osv")
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
MAX_VULNS = 50


def normalize_osv(vuln: dict[str, Any]) -> dict[str, Any] | None:
    cve_id = next((alias for alias in vuln.get("aliases", []) if str(alias).startswith("CVE-")), None)
    if not cve_id:
        return None
    affected_versions: list[str] = []
    for affected in vuln.get("affected", []):
        affected_versions.extend(str(v) for v in affected.get("versions", [])[:20])
    return {
        "cve_id": cve_id,
        "description": (vuln.get("summary") or vuln.get("details") or "")[:5000],
        "affected_versions": sorted(set(affected_versions))[:50],
        "reference_urls": [r.get("url") for r in vuln.get("references", []) if r.get("url")][:20],
        "source": "osv",
    }


def sync_osv(db: Session, package: dict[str, Any]) -> dict[str, Any]:
    name = str(package.get("name") or "").strip()
    ecosystem = str(package.get("ecosystem") or "").strip()
    version = str(package.get("version") or "").strip()
    if not name or not ecosystem or not version:
        raise ValidationError("package requires name, ecosystem and version", {"example": {"name": "openssl", "ecosystem": "Debian", "version": "3.0.1"}})
    try:
        resp = httpx.post(OSV_QUERY_URL, json={"package": {"name": name, "ecosystem": ecosystem}, "version": version}, timeout=20.0)
        resp.raise_for_status()
        vulns = resp.json().get("vulns", []) or []
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("osv_sync_failed", extra={"error": str(exc)[:150]})
        record_sync(db, "osv", "error", error=str(exc)[:2000])
        return {"status": "error", "source": "osv", "error": str(exc)[:300], "updated": 0}

    updated = 0
    skipped = 0
    for vuln in vulns[:MAX_VULNS]:
        record = normalize_osv(vuln)
        if record is None:
            skipped += 1
            continue
        upsert_cve(db, record)
        updated += 1
    record_sync(db, "osv", "ok", items=updated)
    return {
        "status": "ok",
        "source": "osv",
        "package": {"name": name, "ecosystem": ecosystem, "version": version},
        "vulns_returned": len(vulns),
        "updated": updated,
        "skipped_without_cve": skipped,
        "note": "OSV renvoie parfois des identifiants non CVE : ils sont comptés mais non importés.",
    }
