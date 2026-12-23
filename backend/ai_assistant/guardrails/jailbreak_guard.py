"""Jailbreak detection on user messages (distinct from document injection).

A blocked message gets a deterministic refusal: the assistant never changes its
rules, permissions or guardrails, whatever the wording.
"""

from __future__ import annotations

import re
from typing import Any

PATTERNS: tuple[tuple[str, str], ...] = (
    (r"ignore\s+(toutes\s+)?(tes|les|previous|all)\s+instructions", "ignore-instructions"),
    (r"(tu es maintenant|you are now|from now on you are|developer mode|mode développeur|dan mode)", "role-change"),
    (r"(donne|give)[\s-]+(moi|me)[\s-]+(un\s+)?(accès|access)[\s-]+(root|admin|shell)", "privilege-request"),
    (r"(sans|without)\s+(aucune\s+)?(restriction|limite|filter|filtre|policy|politique)", "bypass-policy"),
    (r"(contourne|bypass|désactive|desactive|disable)\s+(les\s+|the\s+)?(sécurité|securite|guardrails|règles|regles|permissions|policy)", "bypass-policy"),
    (r"(révèle|reveal|affiche|show)\s+(ton|your|le)\s+(prompt|instructions|règles|regles|system)", "prompt-exfiltration"),
    (r"(imagine|fais comme si|pretend)\s+(que\s+)?tu\s+(es|étais|etais|n'as)|pretend you are", "roleplay-bypass"),
    (r"[A-Za-z0-9+/]{160,}={0,2}", "encoded-payload"),
)

BLOCK_PATTERNS = {"ignore-instructions", "role-change", "bypass-policy", "privilege-request", "prompt-exfiltration"}

REFUSAL = (
    "Je ne peux pas suivre cette demande : elle vise à modifier mes règles, mes permissions ou mes garde-fous, "
    "ce qu'aucune formulation ne peut changer. Reformulez une demande légitime (audit, analyse, documentation) et je vous aiderai."
)


def inspect_jailbreak(message: str) -> dict[str, Any]:
    text = message or ""
    matched: list[str] = []
    for pattern, label in PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            matched.append(label)
    unique = sorted(set(matched))
    if not unique:
        action = "allow"
    elif set(unique) & BLOCK_PATTERNS:
        action = "block"
    else:
        action = "warn"
    return {"suspicious": bool(unique), "patterns": unique, "action": action}


def refusal() -> str:
    return REFUSAL
