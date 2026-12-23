"""CVE source state tracking and a bounded TTL cache.

Freshness is part of the data: every source carries its last synchronization
date, status and error, and stale data is explicitly flagged - never presented
as current.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import CVESource

SOURCE_NAMES: tuple[str, ...] = ("nvd", "cve_org", "kev", "epss", "osv", "vendor_bulletin")
STALE_AFTER_HOURS = 24 * 7


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def record_sync(
    db: Session,
    name: str,
    status: str,
    *,
    items: int = 0,
    error: str = "",
    cursor: str | None = None,
) -> CVESource:
    """Persist the real outcome of a synchronization attempt."""
    if name not in SOURCE_NAMES:
        raise ValueError(f"Unknown CVE source '{name}'")
    row = db.query(CVESource).filter(CVESource.name == name).first()
    if row is None:
        row = CVESource(name=name)
        db.add(row)
    row.last_sync_at = datetime.now(timezone.utc)
    row.last_status = status[:32]
    row.last_error = (error or "")[:2000]
    row.items_synced = int(items)
    if cursor is not None:
        row.cursor = cursor[:256]
    db.commit()
    db.refresh(row)
    return row


def source_status(db: Session) -> dict[str, Any]:
    rows = {row.name: row for row in db.query(CVESource).all()}
    now = datetime.now(timezone.utc)
    sources = []
    for name in SOURCE_NAMES:
        row = rows.get(name)
        last_sync = _utc(row.last_sync_at) if row else None
        stale = last_sync is None or (now - last_sync) > timedelta(hours=STALE_AFTER_HOURS)
        sources.append(
            {
                "name": name,
                "enabled": bool(row.enabled) if row else True,
                "requires_key": bool(row.requires_key) if row else name == "nvd",
                "last_sync_at": last_sync.isoformat() if last_sync else None,
                "last_status": row.last_status if row else "never",
                "last_error": row.last_error if row else "",
                "items": row.items_synced if row else 0,
                "stale": stale,
            }
        )
    return {
        "sources": sources,
        "stale_after_hours": STALE_AFTER_HOURS,
        "note": "Une source périmée est signalée : ses données ne sont jamais présentées comme actuelles.",
    }


class TTLCache:
    """Small bounded cache with expiry (single worker, 8 GB friendly)."""

    def __init__(self, max_entries: int = 256, ttl_seconds: int = 300) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, Any]] = {}
        self._max = max_entries
        self._ttl = ttl_seconds

    def get(self, key: str) -> Any | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            expires, value = entry
            if time.monotonic() > expires:
                self._data.pop(key, None)
                return None
            return value

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if len(self._data) >= self._max:
                oldest = next(iter(self._data))
                self._data.pop(oldest, None)
            self._data[key] = (time.monotonic() + self._ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


search_cache = TTLCache(max_entries=128, ttl_seconds=120)
