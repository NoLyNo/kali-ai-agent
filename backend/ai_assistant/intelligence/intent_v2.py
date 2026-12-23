"""Intent Understanding V2: wraps the existing 15-intent engine.

- Adds alias intentions that map to EXISTING intents (no duplicates).
- Detects secondary intents, ambiguity and when a clarification is required.
- Maps intents to agents and capabilities (declarative, no permission).

The classifier never authorizes an operation: `authorizes_operation` is False.
"""

from __future__ import annotations

from backend.ai_assistant.core.intent_engine import intent_engine
from backend.ai_assistant.contracts.intent import IntentDecisionV2
from backend.contracts.assistant import AssistantIntent

# New labels requested by the V2 architecture, mapped to existing intents.
ALIASES: dict[str, AssistantIntent] = {
    "EQUIPMENT_IDENTIFICATION": AssistantIntent.NETWORK_ANALYSIS,
    "NETWORK_TROUBLESHOOTING": AssistantIntent.NETWORK_MONITORING,
    "CVE_SEARCH": AssistantIntent.VULNERABILITY_ANALYSIS,
    "ATTACK_PATH_ANALYSIS": AssistantIntent.NETWORK_ANALYSIS,
    "MISSION_PLANNING": AssistantIntent.SECURITY_AUDIT,
    "TOOL_DISCOVERY": AssistantIntent.GENERAL_ASSISTANCE,
}

ALIAS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "EQUIPMENT_IDENTIFICATION": ("identifie", "identification", "quel équipement", "empreinte"),
    "NETWORK_TROUBLESHOOTING": ("ne répond pas", "panne", "dépannage", "troubleshoot", "lent", "latence"),
    "CVE_SEARCH": ("cve-", "recherche cve", "cherche la cve"),
    "ATTACK_PATH_ANALYSIS": ("chemin d'attaque", "attack path", "propagation"),
    "MISSION_PLANNING": ("planifie", "plan de mission", "prépare une mission"),
    "TOOL_DISCOVERY": ("quel outil", "outils disponibles", "outil pour"),
}

INTENT_AGENTS: dict[AssistantIntent, list[str]] = {
    AssistantIntent.NETWORK_DISCOVERY: ["NetworkDiscoveryAgent"],
    AssistantIntent.NETWORK_ANALYSIS: ["NetworkScannerAgent", "NetworkArchitectAgent"],
    AssistantIntent.NETWORK_MONITORING: ["NetworkMonitoringAgent"],
    AssistantIntent.SECURITY_AUDIT: ["NetworkScannerAgent", "VulnerabilityAnalysisAgent"],
    AssistantIntent.VULNERABILITY_ANALYSIS: ["VulnerabilityAnalysisAgent"],
    AssistantIntent.CONFIGURATION_AUDIT: ["ConfigurationAuditAgent", "FirewallSecurityAgent"],
    AssistantIntent.CONFIGURATION_GENERATION: ["NetworkArchitectAgent"],
    AssistantIntent.INCIDENT_ANALYSIS: ["ThreatDetectionAgent", "IncidentResponseAgent"],
    AssistantIntent.INCIDENT_RESPONSE: ["IncidentResponseAgent"],
    AssistantIntent.THREAT_HUNTING: ["ThreatDetectionAgent"],
    AssistantIntent.FIREWALL_ANALYSIS: ["FirewallSecurityAgent"],
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT: ["ActiveDirectorySecurityAgent"],
    AssistantIntent.REPORT_GENERATION: ["ReportingAgent"],
    AssistantIntent.KNOWLEDGE_QUERY: ["KnowledgeAgent"],
    AssistantIntent.GENERAL_ASSISTANCE: [],
    AssistantIntent.UNKNOWN: [],
}

INTENT_CAPABILITIES: dict[AssistantIntent, list[str]] = {
    AssistantIntent.NETWORK_DISCOVERY: ["host_discovery"],
    AssistantIntent.NETWORK_ANALYSIS: ["network_scan", "topology_analysis"],
    AssistantIntent.NETWORK_MONITORING: ["latency_measure"],
    AssistantIntent.SECURITY_AUDIT: ["network_scan", "cve_correlation"],
    AssistantIntent.VULNERABILITY_ANALYSIS: ["cve_correlation"],
    AssistantIntent.CONFIGURATION_AUDIT: ["config_read", "config_analysis"],
    AssistantIntent.CONFIGURATION_GENERATION: ["config_proposal"],
    AssistantIntent.INCIDENT_ANALYSIS: ["alert_analysis", "incident_triage"],
    AssistantIntent.INCIDENT_RESPONSE: ["incident_triage"],
    AssistantIntent.THREAT_HUNTING: ["log_search"],
    AssistantIntent.FIREWALL_ANALYSIS: ["exposure_analysis"],
    AssistantIntent.ACTIVE_DIRECTORY_AUDIT: ["ad_export_analysis"],
    AssistantIntent.REPORT_GENERATION: ["report"],
    AssistantIntent.KNOWLEDGE_QUERY: ["rag_search"],
    AssistantIntent.GENERAL_ASSISTANCE: [],
    AssistantIntent.UNKNOWN: [],
}


class IntentV2Engine:
    def detect_with_base(self, message: str):
        """Return (V2 decision, existing engine decision) - one classification only."""
        base = intent_engine.classify(message)
        return self._build(message, base), base

    def detect(self, message: str) -> IntentDecisionV2:
        return self.detect_with_base(message)[0]

    def _build(self, message: str, base) -> IntentDecisionV2:
        lowered = (message or "").lower()

        matched_aliases = [alias for alias, keywords in ALIAS_KEYWORDS.items() if any(keyword in lowered for keyword in keywords)]
        scores = base.scores  # {intent_value: score}
        ordered = sorted(scores.items(), key=lambda item: -item[1])
        ambiguity = len(ordered) > 1 and ordered[0][1] == ordered[1][1]
        secondary = [AssistantIntent(name) for name, score in ordered[1:3] if score > 0 and score >= max(1, ordered[0][1] - 1)] if len(ordered) > 1 else []

        if base.intent == AssistantIntent.UNKNOWN:
            clarification_required = True
            question = intent_engine.clarification()
        elif ambiguity:
            clarification_required = True
            question = f"Deux intentions sont plausibles ({ordered[0][0]} et {ordered[1][0]}). Précisez l'objectif et la cible."
        else:
            clarification_required = False
            question = None

        return IntentDecisionV2(
            primary_intent=base.intent,
            secondary_intents=secondary,
            confidence=base.confidence,
            ambiguity=ambiguity,
            clarification_required=clarification_required,
            clarification_question=question,
            matched_aliases=matched_aliases,
            detection_method="aliases" if matched_aliases else "rules",
        )


def intent_catalog() -> list[dict]:
    """Declarative view of every intent with its aliases, agents and capabilities."""
    aliases_by_intent: dict[AssistantIntent, list[str]] = {}
    for alias, intent in ALIASES.items():
        aliases_by_intent.setdefault(intent, []).append(alias)
    return [
        {
            "intent": intent.value,
            "agents": INTENT_AGENTS.get(intent, []),
            "capabilities": INTENT_CAPABILITIES.get(intent, []),
            "aliases": aliases_by_intent.get(intent, []),
        }
        for intent in [*AssistantIntent]
    ]


intent_v2_engine = IntentV2Engine()
