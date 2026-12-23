"""In-memory provider call metrics (single worker, 8 GB friendly).

Only what is really measurable is recorded: call count, errors, latency.
Token counts and costs are NOT recorded because the provider responses do not
expose them through the current interface - nothing is estimated.
"""

from __future__ import annotations

import threading
from typing import Any


class ProviderMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, dict[str, Any]] = {}

    def record(self, provider: str, latency_ms: float, ok: bool, error: str = "") -> None:
        with self._lock:
            entry = self._data.setdefault(
                provider,
                {"calls": 0, "errors": 0, "total_latency_ms": 0.0, "last_latency_ms": None, "last_error": ""},
            )
            entry["calls"] += 1
            entry["total_latency_ms"] += max(0.0, latency_ms)
            entry["last_latency_ms"] = round(latency_ms, 1)
            if not ok:
                entry["errors"] += 1
                entry["last_error"] = (error or "")[:200]

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                provider: {
                    "calls": value["calls"],
                    "errors": value["errors"],
                    "avg_latency_ms": round(value["total_latency_ms"] / value["calls"], 1) if value["calls"] else None,
                    "last_latency_ms": value["last_latency_ms"],
                    "last_error": value["last_error"],
                }
                for provider, value in sorted(self._data.items())
            }

    def reset(self) -> None:
        with self._lock:
            self._data.clear()


provider_metrics = ProviderMetrics()
