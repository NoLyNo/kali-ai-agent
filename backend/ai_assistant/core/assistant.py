"""Assistant Core: the entry point of every assistant request.

Pipeline (Phase 4): conversation -> intent -> reasoning -> bounded context ->
grounded answer (RAG + live facts) -> persisted exchange -> contract response.

The assistant never executes anything itself and never bypasses the
orchestrator: mission creation from a plan_preview is wired in a later phase
through the Central Orchestrator (approvals and scope included).
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.ai_assistant.core.context_manager import context_manager
from backend.ai_assistant.core.conversation_manager import conversation_manager
from backend.ai_assistant.core.intent_engine import intent_engine
from backend.ai_assistant.core.reasoning_engine import ReasoningDecision, reasoning_engine
from backend.ai_assistant.intelligence.intent_v2 import INTENT_AGENTS, INTENT_CAPABILITIES, intent_v2_engine
from backend.ai_assistant.guardrails.input_guard import sanitize_message
from backend.ai_assistant.guardrails.output_guard import inspect as inspect_output
from backend.ai_assistant.guardrails.permission_guard import mode_scope
from backend.ai_assistant.modes import get_profile
from backend.contracts.assistant import AssistantIntent, AssistantRequest, AssistantResponse
from backend.database.models import User
from backend.knowledge.providers import ask
from backend.security.audit import record_audit


def _plan_footer(preview: dict) -> str:
    tasks = ", ".join(f"{index + 1}. {t['agent_id']} → {t['task_type']}" for index, t in enumerate(preview.get("tasks", [])[:6]))
    approval = "approbation humaine requise" if preview.get("requires_approval") else "sans approbation préalable"
    return (
        f"\n\nPlan proposé (non exécuté · moteur {preview.get('engine')} · {approval}) :\n{tasks}"
        f"\n{preview.get('note', '')}"
    )


class AssistantEngine:
    def handle(self, db: Session, request: AssistantRequest, user: User) -> AssistantResponse:
        conversation_id = conversation_manager.open(db, request.conversation_id)
        message = sanitize_message(request.message)
        # Credentials pasted by the user are redacted BEFORE anything sees them.
        from backend.ai_assistant.guardrails.input_redaction import redact_secrets

        redaction = redact_secrets(message)
        message = redaction["redacted"]
        request = request.model_copy(update={"message": message})
        v2, decision = intent_v2_engine.detect_with_base(message)
        profile = get_profile(request.mode)
        from backend.ai_assistant.guardrails.jailbreak_guard import inspect_jailbreak, refusal as jailbreak_refusal

        jailbreak = inspect_jailbreak(message)
        if jailbreak["action"] == "block":
            reasoning = ReasoningDecision(
                intent=decision.intent,
                goal="Protéger les règles de sécurité de la plateforme",
                proposed_action="refuse",
                rationale=f"Motifs détectés : {', '.join(jailbreak['patterns'])}",
                message=jailbreak_refusal(),
            )
        elif profile.allows(decision.intent) and v2.clarification_required and decision.intent.value != "UNKNOWN":
            reasoning = ReasoningDecision(
                intent=decision.intent,
                goal="Lever l'ambiguïté de la demande",
                hypotheses=[],
                missing_information=["intention précise", "cible"],
                proposed_action="clarify",
                rationale="Deux intentions sont plausibles à score égal.",
                message=v2.clarification_question or "Précisez votre demande.",
            )
        elif profile.allows(decision.intent):
            reasoning = reasoning_engine.decide(db, request, decision)
        else:
            allowed = sorted(i.value for i in profile.intents) if profile.intents is not None else "toutes"
            message_text = (
                f"Le mode « {profile.label} » ne couvre pas l'intention {decision.intent.value}. "
                f"Intentions couvertes : {allowed}. Changez de mode ou reformulez votre demande."
            )
            reasoning = ReasoningDecision(
                intent=decision.intent,
                goal="Respecter le périmètre du mode sélectionné",
                proposed_action="clarify",
                rationale=f"Mode {profile.label} restreint : aucune action exécutée.",
                message=message_text,
            )

        context_summary: dict = {}
        mission_id: str | None = None
        mission_status: str | None = None
        reasoning_payload = reasoning.to_dict()
        if reasoning.proposed_action in {"clarify", "refuse"}:
            answer = reasoning.message or intent_engine.clarification()
            provider, model, sources = "local_rules", "", []
        else:
            from backend.ai_assistant.intelligence.model_router import enforce_privacy

            effective_provider, privacy_note = enforce_privacy(request.provider)
            context = context_manager.build(db, request, decision, user, profile)
            context_summary = context.to_dict()
            if privacy_note:
                context_summary = {**context_summary, "privacy": privacy_note}
            from backend.ai_assistant.intelligence.reasoning_v2 import reasoning_engine_v2

            trace = reasoning_engine_v2.trace(db, request, decision, context.facts)
            reasoning_payload = {**reasoning_payload, "trace": trace.model_dump(mode="json")}
            result = ask(
                db,
                request.message,
                use_rag=request.use_rag,
                provider_name=effective_provider,
                conversation=context.history,
            )
            answer, provider, model, sources = result.answer, result.provider, result.model, result.sources
            if context.stale_warnings:
                answer += "\n\nAttention : " + " ".join(context.stale_warnings)
            if reasoning.proposed_action == "propose_configuration" and reasoning.message:
                answer = reasoning.message + "\n\n" + answer
            if reasoning.plan_preview:
                answer += _plan_footer(reasoning.plan_preview)

        # Central Orchestrator connection: only on explicit opt-in, and the
        # orchestrator re-validates scope, risk and approval.
        if reasoning.proposed_action == "create_mission" and request.execute_mission:
            from backend.core.errors import AppError
            from backend.orchestration.core_orchestrator import central_orchestrator
            from backend.orchestration.runner import mission_runner

            try:
                mission = central_orchestrator.submit_mission(
                    db,
                    objective=request.message,
                    target=reasoning.target,
                    owner=user.username,
                )
                mission_id, mission_status = mission["id"], mission["status"]
                if request.run_mission and mission_status == "READY":
                    mission_runner.start(db, mission_id, user.username)
                    mission_status = "RUNNING"
                answer += f"\n\nMission créée : {mission_id} (statut {mission_status}). Suivez-la et consultez ses résultats dans la section Missions."
            except AppError as exc:
                answer += f"\n\nMission non créée : {exc.message}"
                mission_status = "REFUSED"

        if redaction["changed"]:
            context_summary = {**context_summary, "redactions": redaction["redactions"]}
        # Output guard: no secrets, no unsupported 'confirmed' claims.
        guarded = inspect_output(answer)
        answer = guarded["answer"]
        from backend.ai_assistant.core.response_synthesizer import synthesize

        synthesis = synthesize(
            answer,
            format=decision.response_format,
            reasoning_trace=(reasoning_payload.get("trace") or {}),
            sources=sources,
            uncertainty=(reasoning_payload.get("trace") or {}).get("missing_information") or [],
        )
        answer = synthesis["answer"]
        context_summary = {
            **context_summary,
            "mode_scope": mode_scope(request.mode),
            "output_guard_issues": guarded["issues"],
            "response_structure": {key: (len(value) if isinstance(value, list) else value) for key, value in synthesis["structured"].items()},
            "intent_agents": INTENT_AGENTS.get(v2.primary_intent, []),
            "intent_capabilities": INTENT_CAPABILITIES.get(v2.primary_intent, []),
            "secondary_intents": [intent.value for intent in v2.secondary_intents],
            "matched_aliases": v2.matched_aliases,
            "ambiguity": v2.ambiguity,
        }

        conversation_manager.record_exchange(
            db,
            conversation_id=conversation_id,
            user_id=user.username,
            question=request.message,
            answer=answer,
            provider=provider,
            model=model,
            sources=sources,
        )
        record_audit(
            db,
            user.username,
            "assistant.chat",
            conversation_id,
            details={"intent": decision.intent.value, "mode": request.mode.value, "provider": provider, "proposed_action": reasoning.proposed_action},
        )
        return AssistantResponse(
            conversation_id=conversation_id,
            intent=decision.intent,
            mode=request.mode,
            answer=answer,
            format=decision.response_format,
            sources=sources,
            provider=provider,
            model=model,
            intent_confidence=decision.confidence,
            requires_mission=decision.requires_mission,
            mission_intent=decision.mission_intent,
            mission_id=mission_id,
            mission_status=mission_status,
            context_summary=context_summary,
            reasoning=reasoning_payload,
            plan_preview=reasoning.plan_preview,
        )


assistant_engine = AssistantEngine()
