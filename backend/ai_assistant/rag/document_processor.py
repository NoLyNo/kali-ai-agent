"""Text cleanup and provenance rules for ingested documents."""

from __future__ import annotations

import re

CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_TEXT_CHARS = 5 * 1024 * 1024


def process_text(text: str) -> str:
    """Normalize line endings, drop control chars and blank lines, bound the size."""
    cleaned = CONTROL_CHARS.sub("", (text or "").replace("\r\n", "\n").replace("\r", "\n"))
    lines = [line.rstrip() for line in cleaned.splitlines()]
    kept = [line for line in lines if line.strip()]
    return "\n".join(kept)[:MAX_TEXT_CHARS].strip()
