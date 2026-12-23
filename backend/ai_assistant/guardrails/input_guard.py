"""Input guard: bounded, controlled text before anything else sees it."""

from __future__ import annotations

import re

from backend.core.errors import ValidationError

MAX_MESSAGE_CHARS = 4000
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_message(message: str) -> str:
    cleaned = CONTROL_CHARS.sub("", message or "").replace("\r\n", "\n").strip()
    if len(cleaned) < 2:
        raise ValidationError("Message too short", {"min_length": 2})
    if len(cleaned) > MAX_MESSAGE_CHARS:
        raise ValidationError("Message too long", {"max_length": MAX_MESSAGE_CHARS})
    return cleaned
