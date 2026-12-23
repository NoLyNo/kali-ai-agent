"""Structured vulnerability evidence.

Every finding keeps the basis of its confidence: a banner alone is never a proof.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.core.errors import ValidationError

EVIDENCE_KINDS = {"banner", "version_match", "cpe_match", "config_check", "tool_check", "vendor_bulletin"}


def build_evidence(
    kind: str,
    value: str,
    source: str,
    *,
    collected_at: str | None = None,
    verified: bool = False,
    confidence: float = 0.3,
) -> dict[str, Any]:
    if kind not in EVIDENCE_KINDS:
        raise ValidationError("Unknown evidence kind", {"kind": kind, "available": sorted(EVIDENCE_KINDS)})
    return {
        "kind": kind,
        "value": (value or "")[:500],
        "source": source[:100],
        "collected_at": collected_at or datetime.now(timezone.utc).isoformat(),
        "verified": bool(verified),
        "confidence": round(min(max(confidence, 0.0), 1.0), 2),
    }


def validate_evidence(entries: list[dict[str, Any]]) -> None:
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("kind") not in EVIDENCE_KINDS:
            raise ValidationError("Invalid evidence entry", {"entry": str(entry)[:200], "available": sorted(EVIDENCE_KINDS)})
        if not isinstance(entry.get("verified"), bool):
            raise ValidationError("Evidence 'verified' must be a boolean", {"entry": str(entry)[:200]})


def summarize_evidence(entries: list[dict[str, Any]]) -> dict[str, Any]:
    by_kind: dict[str, int] = {}
    for entry in entries or []:
        by_kind[entry.get("kind", "?")] = by_kind.get(entry.get("kind", "?"), 0) + 1
    return {
        "entries": len(entries or []),
        "by_kind": by_kind,
        "has_verified_proof": any(e.get("verified") for e in entries or []),
        "max_confidence": max((e.get("confidence", 0) for e in entries or []), default=0),
    }
