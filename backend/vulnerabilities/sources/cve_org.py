"""CVE.org (CVE Services) connector: official records fetched one by one.

The public API exposes single CVE records; synchronization is therefore an
explicit bounded list, never a mass download.
"""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.orm import Session

from backend.core.errors import ValidationError
from backend.core.logging import get_logger
from backend.security.validation import validate_cve_id
from backend.vulnerabilities.feeds import upsert_cve
from backend.vulnerabilities.sources.base import record_sync

log = get_logger("cve_org")
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
MAX_PER_SYNC = 20


def normalize_cve_org(raw: dict[str, Any]) -> dict[str, Any] | None:
    cve_id = (raw.get("cveMetadata") or {}).get("cveId", "")
    try:
        validate_cve_id(cve_id)
    except Exception:  # noqa: BLE001 - invalid external data is skipped
        return None
    cna = (raw.get("containers") or {}).get("cna") or {}
    descriptions = [d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang") == "en"]
    cvss_score = None
    cvss_vector = None
    for metric in cna.get("metrics", []):
        for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            if key in metric:
                cvss_score = metric[key].get("baseScore")
                cvss_vector = metric[key].get("vectorString")
                break
        if cvss_score is not None:
            break
    references = [r.get("url") for r in cna.get("references", []) if r.get("url")]
    return {
        "cve_id": cve_id,
        "description": (descriptions[0] if descriptions else "")[:5000],
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "reference_urls": references[:20],
        "source": "cve_org",
    }


def sync_cve_org(db: Session, cve_ids: list[str]) -> dict[str, Any]:
    if not cve_ids:
        raise ValidationError("cve_ids is required to synchronize CVE.org", {"example": {"feeds": ["cve_org"], "cve_ids": ["CVE-2021-44228"]}})
    updated = 0
    errors: list[str] = []
    for cve_id in cve_ids[:MAX_PER_SYNC]:
        try:
            validate_cve_id(cve_id)
        except Exception:  # noqa: BLE001
            errors.append(f"{cve_id}: identifiant invalide")
            continue
        try:
            resp = httpx.get(CVE_ORG_URL.format(cve_id=cve_id), timeout=15.0, follow_redirects=True)
            resp.raise_for_status()
            record = normalize_cve_org(resp.json())
            if record is None:
                errors.append(f"{cve_id}: enregistrement non exploitable")
                continue
            upsert_cve(db, record)
            updated += 1
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"{cve_id}: {str(exc)[:150]}")
            log.warning("cve_org_fetch_failed", extra={"cve_id": cve_id, "error": str(exc)[:150]})
    status = "ok" if updated and not errors else ("partial" if updated else "error")
    record_sync(db, "cve_org", status, items=updated, error="; ".join(errors)[:2000])
    return {"status": status, "source": "cve_org", "updated": updated, "errors": len(errors), "error_details": errors[:5]}
