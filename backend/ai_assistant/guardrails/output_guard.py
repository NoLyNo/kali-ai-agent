"""Output guard: no secrets, no unsupported 'confirmed' claims in assistant answers."""

from __future__ import annotations

import re
from typing import Any

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bsk-[A-Za-z0-9]{16,}\b", "openai-like-key"),
    (r"\bgsk_[A-Za-z0-9]{16,}\b", "groq-key"),
    (r"\bAIza[0-9A-Za-z_\-]{30,}\b", "google-key"),
    (r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b", "anthropic-key"),
    (r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", "jwt"),
    (r"(?i)(password|mot de passe)\s*[:=]\s*\S{6,}", "password-assignment"),
)

CONFIRMED_CLAIM_RE = re.compile(r"vulnérabilité\s+(est\s+)?confirmée", re.IGNORECASE)


def inspect(answer: str) -> dict[str, Any]:
    issues: list[str] = []
    safe_answer = answer
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, safe_answer):
            issues.append(label)
            safe_answer = re.sub(pattern, "[REDACTED]", safe_answer)
    if CONFIRMED_CLAIM_RE.search(safe_answer) and "preuve" not in safe_answer.lower():
        issues.append("unsupported-confirmed-claim")
        safe_answer += (
            "\n\nNote : un statut « confirmée » exige une preuve d'outil vérifiable ; "
            "une correspondance de version seule ne confirme jamais une vulnérabilité."
        )
    return {"safe": not issues, "issues": issues, "answer": safe_answer}
