"""Advanced reasoning engine: decomposition, hypotheses, root cause, alternatives, verification.

Deterministic rules only - no hidden chain of thought. The output is a structured
ReasoningTrace: observed facts, hypotheses with confidence, inferences, contradictions,
missing information, recommendations and an explicit verification block.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.core.intent_engine import IntentDecision
from backend.ai_assistant.contracts.common import EvidenceNature
from backend.ai_assistant.contracts.reasoning import Hypothesis, Inference, ObservedFact, ReasoningTrace, RecommendationItem
from backend.contracts.assistant import AssistantRequest, AssistantIntent
from backend.orchestration.analyzer import analyze_request

WORD_RE = re.compile(r"\w{4,}")

MISSION_SENSITIVE_INTENTS = {
    AssistantIntent.NETWORK_DISCOVERY,
    AssistantIntent.NETWORK_ANALYSIS,
    AssistantIntent.NETWORK_MONITORING,
    AssistantIntent.SECURITY_AUDIT,
    AssistantIntent.VULNERABILITY_ANALYSIS,
    AssistantIntent.CONFIGURATION_AUDIT,
    AssistantIntent.INCIDENT_ANALYSIS,
    AssistantIntent.INCIDENT_RESPONSE,
}


def _words(text: str) -> set[str]:
    return set(WORD_RE.findall((text or "").lower()))


class ReasoningEngineV2:
    def decompose(self, decision: IntentDecision, analysis) -> list[str]:
        steps: list[str] = []
        if decision.requires_mission:
            steps += ["Vérifier le périmètre et la cible", "Identifier les agents et outils", "Estimer le risque et les approbations"]
        if decision.intent in {AssistantIntent.INCIDENT_ANALYSIS, AssistantIntent.INCIDENT_RESPONSE}:
            steps += ["Qualifier les alertes liées", "Identifier la cause probable", "Vérifier les preuves disponibles"]
        if decision.intent == AssistantIntent.VULNERABILITY_ANALYSIS:
            steps += ["Vérifier la fraîcheur de la base CVE", "Distinguer correspondance de version et preuve"]
        steps += ["Comparer les options de réponse", "Vérifier les affirmations avant réponse"]
        return steps

    def _hypotheses(self, decision: IntentDecision, facts: list[dict[str, Any]], analysis) -> list[Hypothesis]:
        content = " ".join(str(fact.get("content", "")) for fact in facts).lower()
        hypotheses: list[Hypothesis] = []
        if decision.requires_mission:
            hypotheses.append(Hypothesis(statement="Une mission bornée peut fournir des données vérifiables sur l'infrastructure", confidence=0.7, supporting_evidence=[f"intention {decision.intent.value} + cible autorisée"] if analysis.scope_valid else []))
        if "statut down" in content or "injoignable" in content:
            hypotheses.append(Hypothesis(statement="Cause probable : équipement indisponible (réseau ou service arrêté)", confidence=0.6, supporting_evidence=["fait d'inventaire : hôte non joignable"]))
        if "finding critique" in content:
            hypotheses.append(Hypothesis(statement="Cause probable : vulnérabilité critique présente sur un équipement", confidence=0.55, supporting_evidence=["finding critique actif"]))
        if "incident" in content:
            hypotheses.append(Hypothesis(statement="Cause probable : incident de sécurité en cours", confidence=0.5, supporting_evidence=["incident ouvert en base"]))
        if not hypotheses:
            hypotheses.append(Hypothesis(statement="Aucune donnée d'infrastructure récente : réponse informative uniquement", confidence=0.4))
        return hypotheses

    def _compare(self, hypotheses: list[Hypothesis], facts: list[dict[str, Any]]) -> tuple[list[Inference], list[str]]:
        inferences: list[Inference] = []
        contradictions: list[str] = []
        fact_words = [_words(str(f.get("content", ""))) for f in facts]
        for hypothesis in hypotheses:
            target_words = _words(hypothesis.statement)
            supporting = sum(1 for words in fact_words if words & target_words)
            status = "soutenue" if supporting else "indéterminée"
            inferences.append(Inference(statement=f"{hypothesis.statement} → {status}", basis=f"{supporting} fait(s) concordant(s) parmi {len(facts)}"))
            if "indisponible" in hypothesis.statement.lower() and any("statut up" in str(f.get("content", "")).lower() for f in facts):
                contradictions.append("Hypothèse d'indisponibilité contredite par un hôte marqué up")
        return inferences, contradictions

    def _missing(self, decision: IntentDecision, analysis, facts: list[dict[str, Any]]) -> list[str]:
        missing: list[str] = []
        if decision.requires_mission and not analysis.target:
            missing.append("cible réseau (adresse IP ou CIDR autorisée)")
        if not facts:
            missing.append("contexte d'infrastructure récent")
        if any(f.get("freshness") == "STALE" for f in facts):
            missing.append("données rafraîchies (inventaire ancien)")
        if decision.intent == AssistantIntent.INCIDENT_ANALYSIS:
            missing.append("identifiant d'incident pour un triage précis")
        return missing

    def _recommendations(self, decision: IntentDecision, analysis) -> list[RecommendationItem]:
        items: list[RecommendationItem] = []
        if decision.requires_mission and analysis.scope_valid:
            items.append(RecommendationItem(action=f"Préparer la mission {decision.mission_intent} sur {analysis.target} et faire un Dry Run avant exécution", priority="P2"))
        elif decision.requires_mission:
            items.append(RecommendationItem(action="Demander la cible autorisée avant toute action réseau", priority="P1"))
        items.append(RecommendationItem(action="Vérifier manuellement toute conclusion avant remédiation", priority="P3"))
        return items

    def _verification(self, db: Session, decision: IntentDecision, analysis, facts: list[dict[str, Any]]) -> dict[str, Any]:
        verification: dict[str, Any] = {
            "scope_authorized": analysis.scope_valid if analysis.target else None,
            "facts_count": len(facts),
            "not_verified": ["exploitabilité réelle non testée", "aucune action exécutée par le raisonnement"],
            "checked_by": "règles déterministes",
        }
        if decision.requires_mission and analysis.scope_valid:
            from backend.kali_tools.compatibility import check_compatibility
            from backend.orchestration.mission_plan import ACTION_TOOLS
            from backend.orchestration.planner import build_plan

            plan = build_plan(analysis, "reasoning")
            tools = sorted({ACTION_TOOLS[task.task_type] for task in plan.tasks if task.task_type in ACTION_TOOLS})
            verification["tool_checks"] = [{"tool": tool, "status": check_compatibility(db, tool)["status"]} for tool in tools]
            verification["approval_required"] = analysis.risk_level in {"high", "critical"}
        return verification

    def trace(self, db: Session, request: AssistantRequest, decision: IntentDecision, facts: list[dict[str, Any]]) -> ReasoningTrace:
        analysis = analyze_request(db, request.message, None)
        observed = [
            ObservedFact(statement=str(fact.get("content", ""))[:500], evidence_reference=fact.get("evidence_ref"), nature=EvidenceNature.OBSERVED)
            for fact in facts[:8]
        ]
        hypotheses = self._hypotheses(decision, facts, analysis)
        inferences, contradictions = self._compare(hypotheses, facts)
        # Decomposition is attached as inferences so it stays visible and auditable.
        for step in self.decompose(decision, analysis):
            inferences.append(Inference(statement=f"Étape d'analyse : {step}", basis="décomposition déterministe"))
        recommendations = self._recommendations(decision, analysis)
        confidence = round(sum(h.confidence for h in hypotheses) / len(hypotheses), 2) if hypotheses else 0.3
        return ReasoningTrace(
            objective=request.message[:500],
            observed_facts=observed,
            hypotheses=hypotheses,
            inferences=inferences[:20],
            contradictions=contradictions,
            missing_information=self._missing(decision, analysis, facts),
            recommendations=recommendations,
            confidence=confidence,
            evidence_references=[str(f.get("evidence_ref")) for f in facts if f.get("evidence_ref")][:20],
            verification=self._verification(db, decision, analysis, facts),
        )


reasoning_engine_v2 = ReasoningEngineV2()
