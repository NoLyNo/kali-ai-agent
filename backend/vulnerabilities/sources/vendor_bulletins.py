"""Vendor security bulletins: validated JSON import (no scraping, no credentials)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import ValidationError
from backend.vulnerabilities.feeds import import_cves
from backend.vulnerabilities.sources.base import record_sync

MAX_BULLETINS = 500


def sync_vendor_bulletins(db: Session, records: list[dict[str, Any]]) -> dict[str, Any]:
    if not records:
        raise ValidationError(
            "bulletins records are required",
            {"example": {"feeds": ["vendor_bulletin"], "bulletins": [{"cve_id": "CVE-2026-1234", "description": "...", "source": "vendor_bulletin"}]}},
        )
    normalized = [{**record, "source": record.get("source") or "vendor_bulletin"} for record in records[:MAX_BULLETINS]]
    out = import_cves(db, normalized)
    status = "ok" if out["imported"] and not out["errors"] else ("partial" if out["imported"] else "error")
    record_sync(db, "vendor_bulletin", status, items=out["imported"], error="; ".join(out["errors"])[:2000])
    return {**out, "status": status, "source": "vendor_bulletin"}
