"""Request Analyzer: deterministic intent, scope, risk and permission analysis.

Works without any LLM. A provider may later enrich the summary, but the
security decisions (scope, risk, permissions) stay rule-based and explainable.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from backend.security.policy import PolicyGuard

IP_OR_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")

INTENTS: dict[str, dict[str, Any]] = {
    "network_audit": {
        "keywords": ("audit", "réseau", "reseau", "network", "complet", "complete"),
        "risk": "medium",
        "permissions": ["scan"],
        "outcome": "Inventaire, exposition et vulnérabilités connues du périmètre ciblé",
        "requires_target": True,
    },
    "discovery": {
        "keywords": ("découverte", "decouverte", "discovery", "inventaire", "arp"),
        "risk": "low",
        "permissions": ["scan"],
        "outcome": "Inventaire des hôtes visibles",
        "requires_target": True,
    },
    "vulnerability_analysis": {
        "keywords": ("vulnérabilité", "vulnerabilite", "cve", "corrélation", "correlation", "faiblesse"),
        "risk": "medium",
        "permissions": ["analyze"],
        "outcome": "Findings corrélés et priorisés",
        "requires_target": False,
    },
    "incident_investigation": {
        "keywords": ("incident", "investigation", "intrusion", "compromission", "alerte", "alert"),
        "risk": "high",
        "permissions": ["analyze"],
        "outcome": "Qualification de l'incident et playbook associé",
        "requires_target": False,
    },
    "configuration_audit": {
        "keywords": ("configuration", "config", "sauvegarde", "backup", "durcissement", "hardening"),
        "risk": "medium",
        "permissions": ["backup"],
        "outcome": "Configurations sauvegardées, auditées et différentielles expliquées",
        "requires_target": False,
    },
    "monitoring": {
        "keywords": ("surveillance", "monitoring", "supervision", "disponibilité", "disponibilite"),
        "risk": "low",
        "permissions": ["monitor"],
        "outcome": "Mesures de disponibilité et alertes associées",
        "requires_target": True,
    },
    "reporting": {
        "keywords": ("rapport", "report", "synthèse", "synthese", "document"),
        "risk": "low",
        "permissions": ["report"],
        "outcome": "Rapport HTML/PDF généré à partir des données réelles",
        "requires_target": False,
    },
}

# Most specific intents first: on equal keyword matches the generic network audit
# must never shadow a more precise intent (e.g. "surveillance du réseau").
INTENT_PRIORITY = (
    "incident_investigation",
    "configuration_audit",
    "vulnerability_analysis",
    "monitoring",
    "reporting",
    "discovery",
    "network_audit",
)


@dataclass
class RequestAnalysis:
    intent: str
    confidence: float
    objective: str
    target: str | None
    scope_valid: bool
    scope_reason: str
    risk_level: str
    required_permissions: list[str]
    expected_outcome: str
    requires_target: bool = True
    matched_keywords: list[str] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent,
            "confidence": self.confidence,
            "objective": self.objective,
            "target": self.target,
            "scope_valid": self.scope_valid,
            "scope_reason": self.scope_reason,
            "risk_level": self.risk_level,
            "required_permissions": self.required_permissions,
            "expected_outcome": self.expected_outcome,
            "requires_target": self.requires_target,
            "matched_keywords": self.matched_keywords,
            "rationale": self.rationale,
        }


def _extract_target(objective: str, target: str | None) -> str | None:
    if target:
        return target.strip()
    match = IP_OR_CIDR_RE.search(objective)
    return match.group(0) if match else None


def _validate_scope(db: Session | None, target: str | None) -> tuple[bool, str]:
    if not target:
        return False, "Aucune cible fournie (adresse IP ou CIDR attendue)."
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False, "Cible invalide (IP ou CIDR attendu)."
    guard = PolicyGuard()
    if db is not None:
        authorized = guard.is_authorized(str(net.network_address), db=db) or any(
            net.subnet_of(a) or net.overlaps(a) for a in guard.authorized_networks_db(db)
        )
    else:
        authorized = any(net.subnet_of(a) or net.overlaps(a) for a in guard.settings.authorized_cidrs())
    return (True, "Cible dans le périmètre autorisé.") if authorized else (False, "Cible hors du périmètre autorisé (AUTHORIZED_NETWORKS).")


def analyze_request(db: Session, objective: str, target: str | None = None) -> RequestAnalysis:
    text = (objective or "").lower()
    best_intent = "discovery"
    best_matches: list[str] = []
    for intent in INTENT_PRIORITY:
        matches = [kw for kw in INTENTS[intent]["keywords"] if kw in text]
        if len(matches) > len(best_matches):
            best_intent, best_matches = intent, matches
    spec = INTENTS[best_intent]
    confidence = min(0.9, 0.35 + 0.15 * len(best_matches)) if best_matches else 0.25

    resolved_target = _extract_target(objective, target)
    scope_valid, scope_reason = _validate_scope(db, resolved_target)

    # A complete network audit escalates to a higher risk because it scans actively.
    risk = spec["risk"]
    if best_intent == "network_audit" and "complet" in text:
        risk = "high"

    return RequestAnalysis(
        intent=best_intent,
        confidence=round(confidence, 2),
        objective=objective,
        target=resolved_target,
        scope_valid=scope_valid,
        scope_reason=scope_reason,
        risk_level=risk,
        required_permissions=spec["permissions"],
        expected_outcome=spec["outcome"],
        requires_target=bool(spec.get("requires_target", True)),
        matched_keywords=best_matches,
        rationale=(
            f"Intention '{best_intent}' déduite des mots-clés {best_matches or ['(aucun)']} ; "
            f"risque {risk} ; cible {'validée' if scope_valid else 'refusée'} par la politique."
        ),
    )
