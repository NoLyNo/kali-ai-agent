"""AI Assistant API: chat facade, conversations, providers, memory, status, tools."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.ai_assistant.core.assistant import assistant_engine
from backend.ai_assistant.core.conversation_manager import conversation_manager
from backend.contracts.assistant import AssistantRequest, ToolCallRequest
from backend.database.base import get_db
from backend.database.models import User
from backend.knowledge.memory import memory_overview
from backend.knowledge.providers import available_providers
from backend.security.rbac import PERMISSIONS, require_permission

router = APIRouter(prefix="/api/v1/assistant", tags=["assistant"])


@router.post("/chat")
def chat(
    body: AssistantRequest,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return assistant_engine.handle(db, body, actor)


@router.get("/conversations")
def conversations(
    limit: int = 30,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return {"conversations": conversation_manager.list(db, actor, limit)}


@router.get("/conversations/{conversation_id}")
def conversation(
    conversation_id: str,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return {"conversation_id": conversation_id, "messages": conversation_manager.transcript(db, conversation_id, actor)}


@router.delete("/conversations/{conversation_id}")
def delete_conversation(
    conversation_id: str,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Owner or administrator; every deletion is audited."""
    return conversation_manager.delete(db, conversation_id, actor)


@router.get("/intents")
def intents(_: User = Depends(require_permission("read"))):
    """Declarative intent catalog: aliases, agents and capabilities (no permission)."""
    from backend.ai_assistant.intelligence.intent_v2 import intent_catalog

    return {
        "intents": intent_catalog(),
        "note": "Les alias se projettent sur les intentions existantes (aucun doublon) ; une intention n'autorise jamais une opération.",
    }


@router.get("/router/status")
def router_status_endpoint(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Deterministic routing decisions + privacy policy (no cost invented)."""
    from backend.ai_assistant.intelligence.model_router import router_status

    return router_status(db)


@router.post("/evaluate")
def evaluate_ai(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    """Deterministic quality evaluation on the fictitious dataset (no provider call)."""
    from backend.ai_assistant.core.evaluation import persist_evaluation, run_evaluation

    report = run_evaluation(db)
    run = persist_evaluation(db, report, actor.username)
    return {"run_id": run.id, "created_at": run.created_at, **{k: report[k] for k in ("cases_total", "by_category", "metrics", "failures", "results", "note")}}


@router.get("/evaluation/runs")
def evaluation_runs(
    limit: int = 20,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import AIEvaluationRun

    rows = db.query(AIEvaluationRun).order_by(AIEvaluationRun.created_at.desc()).limit(min(max(1, limit), 100)).all()
    return [{"id": r.id, "created_at": r.created_at, "cases_total": r.cases_total, "metrics": r.metrics, "actor": r.actor} for r in rows]


@router.post("/learning/propose")
def propose_learning_endpoint(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.core.evaluation import propose_learning

    return propose_learning(db, actor.username)


@router.get("/learning/proposals")
def learning_proposals(
    status: str | None = None,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import AILearningProposal

    query = db.query(AILearningProposal)
    if status:
        query = query.filter(AILearningProposal.status == status)
    rows = query.order_by(AILearningProposal.created_at.desc()).limit(100).all()
    return [{"id": p.id, "kind": p.kind, "payload": p.payload, "status": p.status, "created_at": p.created_at, "decided_by": p.decided_by, "justification": p.justification} for p in rows]


@router.post("/learning/proposals/{proposal_id}/decide")
def decide_learning_proposal(
    proposal_id: str,
    body: LearningDecision,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.core.evaluation import decide_proposal

    return decide_proposal(db, proposal_id, body.decision, body.justification, actor.username)


@router.get("/providers")
def providers(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.providers.provider_manager import provider_manager

    return {
        "providers": available_providers(db),
        "metrics": provider_manager.metrics(),
        "metrics_note": "Latence et erreurs mesurées réellement ; tokens et coûts non suivis (non exposés par l'interface fournisseur).",
    }


@router.get("/models")
def models(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return {
        "models": [
            {"provider": p["name"], "model": p["model"], "configured": p["configured"], "requires_network": p["requires_network"]}
            for p in available_providers(db)
        ]
    }


@router.get("/status")
def status(
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.agents.registry import AGENT_MODULES
    from backend.autonomy.engine import autonomy_engine
    from backend.orchestration.runner import mission_runner
    from backend.resources.manager import resource_manager
    from backend.tools.registry import tool_registry

    providers = available_providers(db)
    resources = resource_manager.snapshot()
    return {
        "providers_configured": sum(1 for p in providers if p["configured"]),
        "providers_total": len(providers),
        "agents": len(AGENT_MODULES),
        "tools_available": sum(1 for t in tool_registry.status() if t["available"]),
        "tools_total": len(tool_registry.status()),
        "mission_runner": mission_runner.status(),
        "autonomy_running": autonomy_engine.status()["running"],
        "resources": {"status": resources["status"], "ram_available_mb": resources["ram"]["available_mb"], "profile": resources["profile"]},
        "user_permissions": sorted(PERMISSIONS.get(actor.role, set())),
        "modes": ["general", "network_admin", "security_analyst", "soc_analyst", "red_team", "blue_team", "purple_team", "expert"],
    }


@router.post("/tools/call")
def call_tool(
    body: ToolCallRequest,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """The only assistant path to a tool: permission + approval + controlled executor."""
    from backend.ai_assistant.tools.tool_call_manager import tool_call_manager

    return tool_call_manager.call(db, body.tool_id, body.args, actor, approval_id=body.approval_id, reason=body.reason)


class MessageCorrection(BaseModel):
    corrected_content: str = Field(min_length=1, max_length=8000)


class LearningDecision(BaseModel):
    decision: str = Field(pattern=r"^(approve|reject)$")
    justification: str = Field(min_length=3, max_length=1000)


@router.get("/memory")
def memory(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.memory.retention import freshness_report
    from backend.core.config import get_settings

    return {**memory_overview(db), "retention_days": get_settings().conversation_retention_days, "freshness": freshness_report(db)}


@router.post("/memory/hygiene")
def memory_hygiene_endpoint(
    older_than_days: int | None = None,
    dry_run: bool = True,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    """Retention purge (dry-run by default) + freshness report. Audited when real."""
    from backend.ai_assistant.memory.retention import memory_hygiene

    return memory_hygiene(db, older_than_days, dry_run, actor.username)


@router.patch("/conversations/{conversation_id}/messages/{message_id}")
def correct_message(
    conversation_id: str,
    message_id: str,
    body: MessageCorrection,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Correct an incorrect memory entry (owner or admin), audited with hashes only."""
    from backend.ai_assistant.memory.retention import correct_conversation_message
    from backend.core.errors import Forbidden

    if not conversation_manager.can_access(db, conversation_id, actor):
        raise Forbidden("Conversation non accessible", {"conversation_id": conversation_id})
    return correct_conversation_message(db, conversation_id, message_id, body.corrected_content, actor.username)


@router.post("/memory/purge")
def purge_memory(
    older_than_days: int = 90,
    dry_run: bool = True,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    """Retention policy. Dry-run by default; a real purge is audited."""
    from backend.knowledge.memory import purge_conversations
    from backend.security.audit import record_audit

    result = purge_conversations(db, older_than_days=older_than_days, dry_run=dry_run)
    if not dry_run and result["deleted"]:
        record_audit(db, actor.username, "assistant.memory_purge", details=result)
    return result


@router.get("/preferences")
def get_preferences(
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.memory.preference_memory import preference_memory

    return {"user": actor.username, "preferences": preference_memory.all(db, actor.id)}


@router.put("/preferences/{key}")
def set_preference(
    key: str,
    body: dict,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.memory.preference_memory import preference_memory

    return preference_memory.set(db, actor.id, key, body.get("value"))


@router.delete("/preferences/{key}")
def delete_preference(
    key: str,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.memory.preference_memory import preference_memory

    return {"key": key, "deleted": preference_memory.delete(db, actor.id, key)}


@router.get("/tools")
def tools(
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.tools.manager import tool_manager

    catalog = tool_manager.catalog(db)
    return {
        "counts": catalog["counts"],
        "tools": [
            {"tool_id": t["tool_id"], "team": t["team"], "risk_level": t["risk_level"], "available": t["available"], "enabled": t["enabled"]}
            for t in catalog["tools"]
        ],
        "user_permissions": sorted(PERMISSIONS.get(actor.role, set())),
        "note": "Les appels d'outils passent par l'exécuteur contrôlé (permissions + approbations).",
    }
