"""Reasoning Engine: structured, verifiable decisions.

It produces a decision record (goal, hypotheses with confidence, missing
information, contradictions, proposed action, rationale) - never a hidden
chain of thought. Deterministic: no LLM is required.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.core.intent_engine import IntentDecision
from backend.ai_assistant.core.mission_planner import assistant_mission_planner
from backend.contracts.assistant import AssistantIntent, AssistantRequest
from backend.orchestration.analyzer import analyze_request

MISSION_CONFIDENT_ACTIONS = {"create_mission"}
CONFIG_HINTS = ("cisco", "mikrotik", "fortinet", "linux", "switch", "routeur", "routeur", "acl", "vlan", "firewall", "pare-feu")


@dataclass
class ReasoningDecision:
    intent: AssistantIntent
    goal: str
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    proposed_action: str = "answer"  # answer | create_mission | propose_configuration | clarify | refuse
    rationale: str = ""
    message: str = ""
    plan_preview: dict[str, Any] | None = None
    mission_intent: str | None = None
    target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent.value,
            "goal": self.goal,
            "hypotheses": self.hypotheses,
            "missing_information": self.missing_information,
            "contradictions": self.contradictions,
            "proposed_action": self.proposed_action,
            "rationale": self.rationale,
            "plan_preview": self.plan_preview,
            "mission_intent": self.mission_intent,
            "target": self.target,
        }


class ReasoningEngine:
    def decide(self, db: Session, request: AssistantRequest, decision: IntentDecision) -> ReasoningDecision:
        message = request.message
        analysis = analyze_request(db, message, None)
        target = analysis.target

        if decision.intent == AssistantIntent.UNKNOWN:
            return ReasoningDecision(
                intent=decision.intent,
                goal="Obtenir une demande exploitable",
                missing_information=["intention", "éventuelle cible réseau"],
                proposed_action="clarify",
                rationale="Aucune règle d'intention n'a dépassé le seuil.",
            )

        if target and not analysis.scope_valid:
            return ReasoningDecision(
                intent=decision.intent,
                goal="Vérifier la conformité de la cible",
                contradictions=[f"La cible {target} demandée est hors du périmètre autorisé (AUTHORIZED_NETWORKS)."],
                proposed_action="refuse",
                rationale=analysis.scope_reason,
                target=target,
                message=(
                    f"Je ne peux pas exécuter cette demande : {analysis.scope_reason} "
                    "Ajoutez la plage dans AUTHORIZED_NETWORKS (ou via Paramètres → Plages autorisées) "
                    "uniquement si vous êtes autorisé à l'auditer."
                ),
            )

        if decision.requires_mission:
            if analysis.requires_target and not target:
                return ReasoningDecision(
                    intent=decision.intent,
                    goal="Préparer une mission d'analyse bornée",
                    missing_information=["cible réseau (adresse IP ou CIDR autorisée)"],
                    proposed_action="clarify",
                    rationale="L'intention exige une cible pour vérifier le périmètre avant toute action.",
                    message="Précisez la cible réseau (IP ou CIDR) à analyser, par exemple « 192.168.1.0/24 ».",
                )
            preview = assistant_mission_planner.preview(db, analysis)
            return ReasoningDecision(
                intent=decision.intent,
                goal=f"Exécuter la mission « {preview['mission_intent']} » sur {target}",
                hypotheses=[
                    {"hypothesis": "Exécuter une mission bornée via l'orchestrateur central", "confidence": round(min(0.9, decision.confidence + 0.1), 2), "basis": f"intention {decision.intent.value} + cible autorisée"},
                    {"hypothesis": "Répondre sans action réseau", "confidence": round(max(0.05, 1 - decision.confidence), 2), "basis": "demande potentiellement informative"},
                ],
                proposed_action="create_mission",
                rationale=f"Intention {decision.intent.value} avec cible validée ; plan de {preview['task_count']} tâche(s) généré par le planificateur d'orchestration.",
                plan_preview=preview,
                mission_intent=preview["mission_intent"],
                target=target,
            )

        if decision.intent == AssistantIntent.CONFIGURATION_GENERATION:
            missing = [] if any(hint in message.lower() for hint in CONFIG_HINTS) else ["constructeur et type d'équipement"]
            return ReasoningDecision(
                intent=decision.intent,
                goal="Proposer une configuration à valider humainement",
                missing_information=missing,
                proposed_action="propose_configuration",
                rationale="Une configuration générée n'est jamais appliquée automatiquement.",
                message="Proposition uniquement : aucune configuration ne sera appliquée automatiquement. Toute modification passe par une sauvegarde, une approbation humaine et un retour arrière.",
            )

        return ReasoningDecision(
            intent=decision.intent,
            goal="Répondre avec les données réelles et les sources",
            hypotheses=[{"hypothesis": "Réponse informative ancrée (RAG + base locale)", "confidence": decision.confidence, "basis": "aucune action réseau requise"}],
            proposed_action="answer",
            rationale="Intention informative : aucune mission n'est nécessaire.",
        )


reasoning_engine = ReasoningEngine()
