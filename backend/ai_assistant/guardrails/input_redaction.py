"""Input redaction: credentials pasted by a user never reach the memory or a provider.

Applied BEFORE classification, persistence and any provider call.
"""

from __future__ import annotations

import re
from typing import Any

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bsk-[A-Za-z0-9_\-]{12,}\b", "openai-like-key"),
    (r"\bgsk_[A-Za-z0-9]{12,}\b", "groq-key"),
    (r"\bAIza[0-9A-Za-z_\-]{20,}\b", "google-key"),
    (r"\bsk-ant-[A-Za-z0-9\-_]{12,}\b", "anthropic-key"),
    (r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", "jwt"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "private-key-block"),
    (r"(?i)\b(password|mot de passe|passphrase)\s*[:=]\s*\S{4,}", "password-assignment"),
)

PLACEHOLDER = "[REDACTED]"


def redact_secrets(message: str) -> dict[str, Any]:
    text = message or ""
    redactions: list[str] = []
    redacted = text
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, redacted):
            redactions.append(label)
            redacted = re.sub(pattern, PLACEHOLDER, redacted)
    return {
        "redacted": redacted,
        "redactions": sorted(set(redactions)),
        "changed": bool(redactions),
    }
