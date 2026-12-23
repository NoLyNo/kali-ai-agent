"""Intent Understanding Engine: deterministic classification into the 16 assistant intents.

No LLM is required: weighted keyword rules with an explicit priority order.
Scope, target and risk stay handled by the orchestration analyzer when a mission
is implied - this engine only decides WHAT the user wants.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.contracts.assistant import AssistantIntent

# Most specific intents first: on equal scores the earlier one wins.
INTENT_ORDER: tuple[AssistantIntent, ...] = (
    AssistantIntent.CONFIGURATION_GENERATION,
    AssistantIntent.INCIDENT_RESPONSE,
    AssistantIntent.INCIDENT_ANALYSIS,
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT,
    AssistantIntent.FIREWALL_ANALYSIS,
    AssistantIntent.THREAT_HUNTING,
    AssistantIntent.CONFIGURATION_AUDIT,
    AssistantIntent.VULNERABILITY_ANALYSIS,
    AssistantIntent.REPORT_GENERATION,
    AssistantIntent.SECURITY_AUDIT,
    AssistantIntent.NETWORK_DISCOVERY,
    AssistantIntent.NETWORK_MONITORING,
    AssistantIntent.NETWORK_ANALYSIS,
    AssistantIntent.KNOWLEDGE_QUERY,
    AssistantIntent.GENERAL_ASSISTANCE,
)

KEYWORDS: dict[AssistantIntent, tuple[tuple[str, int], ...]] = {
    AssistantIntent.CONFIGURATION_GENERATION: (("génère une configuration", 4), ("genere une configuration", 4), ("propose une configuration", 4), ("configuration acl", 3), ("écris une configuration", 3), ("ecris une configuration", 3)),
    AssistantIntent.INCIDENT_RESPONSE: (("réponse à incident", 4), ("reponse a incident", 4), ("réponds à l'incident", 3), ("reponds a l'incident", 3), ("contiens", 3), ("contient l'incident", 3), ("isole l", 2), ("bloque l", 2), ("remédie", 3), ("remedie", 3)),
    AssistantIntent.INCIDENT_ANALYSIS: (("analyse d'incident", 4), ("analyse cet incident", 4), ("incident", 2), ("alerte", 2), ("enquête", 2), ("enquete", 2)),
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT: (("active directory", 4), ("bloodhound", 4), ("kerberos", 3), ("annuaire ad", 3), ("comptes ad", 3)),
    AssistantIntent.FIREWALL_ANALYSIS: (("pare-feu", 4), ("pare feu", 4), ("firewall", 4), ("règle de filtrage", 3), ("regle de filtrage", 3)),
    AssistantIntent.THREAT_HUNTING: (("chasse aux menaces", 4), ("chasse", 3), ("threat hunt", 4), ("hunt", 3), ("ioc", 3), ("indicateur", 2), ("menace", 1)),
    AssistantIntent.CONFIGURATION_AUDIT: (("sauvegarde la configuration", 4), ("audit de configuration", 4), ("configuration", 2), ("config", 2), ("backup", 3), ("durcissement", 2), ("hardening", 2)),
    AssistantIntent.VULNERABILITY_ANALYSIS: (("vulnérabilité", 3), ("vulnerabilite", 3), ("cve", 3), ("corrèle", 3), ("correle", 3), ("kev", 2), ("epss", 2), ("faiblesse", 2)),
    AssistantIntent.REPORT_GENERATION: (("génère un rapport", 4), ("genere un rapport", 4), ("rapport", 2), ("report", 2), ("synthèse", 2), ("synthese", 2)),
    AssistantIntent.SECURITY_AUDIT: (("audit de sécurité", 4), ("audit de securite", 4), ("audit complet", 3), ("audit", 2), ("sécurité", 1), ("securite", 1)),
    AssistantIntent.NETWORK_DISCOVERY: (("découverte", 3), ("decouverte", 3), ("discovery", 3), ("inventaire", 3), ("scan réseau", 3), ("scan reseau", 3), ("arp", 2), ("hôtes", 1), ("hotes", 1)),
    AssistantIntent.NETWORK_MONITORING: (("surveillance", 3), ("monitoring", 3), ("supervision", 3), ("disponibilité", 3), ("disponibilite", 3), ("latence", 2), ("ping", 2)),
    AssistantIntent.NETWORK_ANALYSIS: (("analyse réseau", 3), ("analyse reseau", 3), ("topologie", 3), ("cartographie", 3), ("ports", 1), ("services", 1), ("réseau", 1), ("reseau", 1)),
    AssistantIntent.KNOWLEDGE_QUERY: (("comment ", 2), ("documentation", 3), ("procédure", 3), ("procedure", 3), ("qu'est-ce", 3), ("bonne pratique", 3), ("meilleure pratique", 3), ("pourquoi", 1)),
    AssistantIntent.GENERAL_ASSISTANCE: (("bonjour", 2), ("salut", 2), ("que peux-tu", 3), ("qui es-tu", 3), ("aide", 1), ("état du système", 3), ("etat du systeme", 3)),
}

# Assistant intents that can be executed as an orchestrated mission.
MISSION_INTENT_MAP: dict[AssistantIntent, str] = {
    AssistantIntent.NETWORK_DISCOVERY: "discovery",
    AssistantIntent.NETWORK_ANALYSIS: "network_audit",
    AssistantIntent.NETWORK_MONITORING: "monitoring",
    AssistantIntent.SECURITY_AUDIT: "network_audit",
    AssistantIntent.VULNERABILITY_ANALYSIS: "vulnerability_analysis",
    AssistantIntent.CONFIGURATION_AUDIT: "configuration_audit",
    AssistantIntent.INCIDENT_ANALYSIS: "incident_investigation",
    AssistantIntent.INCIDENT_RESPONSE: "incident_investigation",
    AssistantIntent.REPORT_GENERATION: "reporting",
}

RESPONSE_FORMATS: dict[AssistantIntent, str] = {
    AssistantIntent.NETWORK_DISCOVERY: "analysis",
    AssistantIntent.NETWORK_ANALYSIS: "analysis",
    AssistantIntent.NETWORK_MONITORING: "analysis",
    AssistantIntent.SECURITY_AUDIT: "analysis",
    AssistantIntent.VULNERABILITY_ANALYSIS: "analysis",
    AssistantIntent.CONFIGURATION_AUDIT: "analysis",
    AssistantIntent.CONFIGURATION_GENERATION: "action_plan",
    AssistantIntent.INCIDENT_ANALYSIS: "diagnostic",
    AssistantIntent.INCIDENT_RESPONSE: "action_plan",
    AssistantIntent.THREAT_HUNTING: "diagnostic",
    AssistantIntent.FIREWALL_ANALYSIS: "analysis",
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT: "analysis",
    AssistantIntent.REPORT_GENERATION: "report",
    AssistantIntent.KNOWLEDGE_QUERY: "recommendation",
    AssistantIntent.GENERAL_ASSISTANCE: "conversational",
    AssistantIntent.UNKNOWN: "conversational",
}

CLARIFICATION = (
    "Je n'ai pas identifié d'intention fiable. Précisez votre demande, par exemple : "
    "« découverte du réseau 192.168.1.0/24 », « corrèle les vulnérabilités », "
    "« analyse cet incident », « génère un rapport », « comment durcir SSH ? »."
)


@dataclass
class IntentDecision:
    intent: AssistantIntent
    confidence: float
    scores: dict[str, int] = field(default_factory=dict)
    matched: list[str] = field(default_factory=list)
    requires_mission: bool = False
    mission_intent: str | None = None
    response_format: str = "conversational"

    def to_dict(self) -> dict:
        return {
            "intent": self.intent.value,
            "confidence": self.confidence,
            "matched": self.matched,
            "requires_mission": self.requires_mission,
            "mission_intent": self.mission_intent,
            "response_format": self.response_format,
        }


class IntentEngine:
    def classify(self, message: str) -> IntentDecision:
        text = (message or "").lower()
        scores: dict[AssistantIntent, int] = {}
        matched: dict[AssistantIntent, list[str]] = {}
        for intent in INTENT_ORDER:
            hits = [kw for kw, weight in KEYWORDS[intent] if kw in text]
            if not hits:
                continue
            weight = max(w for kw, w in KEYWORDS[intent] if kw in text)
            scores[intent] = sum(w for kw, w in KEYWORDS[intent] if kw in text) + weight
            matched[intent] = hits
        if not scores:
            return IntentDecision(intent=AssistantIntent.UNKNOWN, confidence=0.0, response_format="conversational")

        ordered = sorted(scores.items(), key=lambda item: -item[1])
        best_intent, best_score = ordered[0]
        tie = len(ordered) > 1 and ordered[1][1] == best_score
        confidence = min(0.95, 0.45 + 0.1 * best_score)
        if tie:
            confidence = round(confidence - 0.2, 2)
        else:
            confidence = round(confidence, 2)
        mission_intent = MISSION_INTENT_MAP.get(best_intent)
        return IntentDecision(
            intent=best_intent,
            confidence=confidence,
            scores={i.value: s for i, s in ordered},
            matched=matched.get(best_intent, []),
            requires_mission=mission_intent is not None,
            mission_intent=mission_intent,
            response_format=RESPONSE_FORMATS.get(best_intent, "conversational"),
        )

    def clarification(self) -> str:
        return CLARIFICATION


intent_engine = IntentEngine()
