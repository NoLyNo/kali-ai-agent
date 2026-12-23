"""AI assistant (RAG-grounded), provider discovery and knowledge base endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.orm import Session

from backend.api.schemas import ChatRequest, KnowledgeDocumentCreate, KnowledgeEvaluation, KnowledgeVersion, ProviderSettingsUpdate
from backend.core.errors import ValidationError
from backend.database.base import get_db
from backend.database.models import KnowledgeDocument, ProviderSetting, User
from backend.database.repository import list_all
from backend.knowledge.providers import SUPPORTED_PROVIDERS, ask, available_providers
from backend.knowledge.rag import ingest_document, search
from backend.security.audit import record_audit
from backend.security.rbac import require_permission
from backend.security.secrets import encrypt_bytes

router = APIRouter(prefix="/api/v1", tags=["ai"])


@router.get("/ai/providers")
def get_providers(_: User = Depends(require_permission("read")), db: Session = Depends(get_db)):
    return {"providers": available_providers(db)}


@router.get("/ai/settings")
def get_ai_settings(_: User = Depends(require_permission("read")), db: Session = Depends(get_db)):
    """Provider settings with configured status. API keys are never returned."""
    return {"providers": available_providers(db), "storage": "Clés chiffrées (Fernet) en base locale, jamais renvoyées par l'API."}


def _check_provider(provider: str) -> str:
    provider = provider.lower().strip()
    if provider not in SUPPORTED_PROVIDERS or provider == "local":
        raise ValidationError("Configurable provider must be ollama, openai or anthropic", {"provider": provider})
    return provider


def _validate_base_url(base_url: str) -> str:
    base_url = base_url.strip().rstrip("/")
    if base_url and not base_url.startswith(("http://", "https://")):
        raise ValidationError("base_url must start with http:// or https://", {"base_url": base_url[:80]})
    return base_url


@router.put("/ai/settings/{provider}")
def update_ai_settings(
    provider: str,
    body: ProviderSettingsUpdate,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    provider = _check_provider(provider)
    row = db.query(ProviderSetting).filter(ProviderSetting.provider == provider).first()
    if row is None:
        row = ProviderSetting(provider=provider)
        db.add(row)
    changed: list[str] = []
    if body.api_key is not None:
        key = body.api_key.strip()
        if key and len(key) < 8:
            raise ValidationError("API key looks too short", {"min_length": 8})
        row.api_key_encrypted = encrypt_bytes(key.encode("utf-8")).decode("utf-8") if key else ""
        changed.append("api_key")
    if body.model is not None:
        row.model = body.model.strip()
        changed.append("model")
    if body.base_url is not None:
        row.base_url = _validate_base_url(body.base_url)
        changed.append("base_url")
    if body.enabled is not None:
        row.enabled = body.enabled
        changed.append("enabled")
    row.updated_by = actor.username
    db.commit()
    record_audit(db, actor.username, "ai.provider_update", provider, details={"fields": changed})
    return {"provider": provider, "updated": changed, "providers": available_providers(db)}


@router.delete("/ai/settings/{provider}")
def delete_ai_settings(
    provider: str,
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    provider = _check_provider(provider)
    row = db.query(ProviderSetting).filter(ProviderSetting.provider == provider).first()
    if row is not None:
        db.delete(row)
        db.commit()
        record_audit(db, actor.username, "ai.provider_reset", provider)
    return {"provider": provider, "reset": row is not None, "providers": available_providers(db)}


@router.post("/ai/chat")
def chat(
    body: ChatRequest,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    import uuid

    from backend.knowledge.memory import conversation_history, save_exchange

    conversation_id = body.conversation_id or uuid.uuid4().hex
    history = conversation_history(db, conversation_id) if body.conversation_id else []
    result = ask(db, body.message, use_rag=body.use_rag, provider_name=body.provider, conversation=history)
    save_exchange(
        db,
        conversation_id=conversation_id,
        user_id=actor.username,
        question=body.message,
        answer=result.answer,
        provider=result.provider,
        model=result.model,
        sources=result.sources,
    )
    record_audit(db, actor.username, "ai.chat", details={"provider": result.provider, "model": result.model, "conversation_id": conversation_id})
    return {
        "answer": result.answer,
        "provider": result.provider,
        "model": result.model,
        "sources": result.sources,
        "grounded": result.grounded,
        "conversation_id": conversation_id,
    }


@router.get("/ai/conversations")
def get_conversations(
    limit: int = 30,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.core.conversation_manager import conversation_manager

    return {"conversations": conversation_manager.list(db, actor, limit)}


@router.get("/ai/conversations/{conversation_id}")
def get_conversation(
    conversation_id: str,
    actor: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.core.conversation_manager import conversation_manager

    return {"conversation_id": conversation_id, "messages": conversation_manager.transcript(db, conversation_id, actor)}


@router.get("/ai/memory")
def get_memory(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.knowledge.memory import memory_overview

    return memory_overview(db)


@router.get("/knowledge/documents")
def get_documents(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    return list_all(db, KnowledgeDocument, limit=limit)


@router.post("/knowledge/documents")
def add_document(
    body: KnowledgeDocumentCreate,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    result = ingest_document(
        db,
        title=body.title,
        content=body.content,
        source=body.source,
        doc_type=body.doc_type,
        version=body.version,
    )
    record_audit(db, actor.username, "knowledge.ingest", result["document_id"], details={"title": body.title})
    return result


@router.get("/knowledge/search")
def knowledge_search(
    q: str,
    top_k: int = 5,
    mode: str = "hybrid",
    rerank: bool = False,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    if len(q.strip()) < 2:
        raise ValidationError("Query too short", {"q": q})
    top_k = min(max(1, top_k), 20)
    if mode == "lexical":
        results = search(db, q, top_k=top_k)
    elif mode == "hybrid":
        from backend.ai_assistant.rag.retriever import hybrid_search

        results = hybrid_search(db, q, top_k=top_k)
    else:
        raise ValidationError("Unknown search mode", {"mode": mode, "available": ["hybrid", "lexical"]})
    if rerank and results:
        from backend.ai_assistant.rag.reranker import rerank as rerank_chunks

        results = rerank_chunks(results, q)
    return {"mode": mode, "reranked": rerank, "results": results}


@router.post("/knowledge/documents/{document_id}/version")
def create_knowledge_version(
    document_id: str,
    body: KnowledgeVersion,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    """Supersede a document with a new version (old version excluded from search)."""
    from backend.ai_assistant.rag.knowledge_engine import create_document_version

    return create_document_version(db, document_id, body.content, actor=actor.username)


@router.get("/knowledge/documents/{document_id}/freshness")
def knowledge_freshness(
    document_id: str,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.ai_assistant.rag.knowledge_engine import document_freshness

    return document_freshness(db, document_id)


@router.post("/knowledge/documents/upload")
async def upload_knowledge_document(
    file: UploadFile = File(...),
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    """Text documents only (.txt .md .log .json .csv .conf .cfg .yaml .yml .ini), 5 MB max."""
    from backend.ai_assistant.rag.knowledge_engine import ingest_uploaded_document

    content = await file.read(5 * 1024 * 1024 + 1)
    return ingest_uploaded_document(db, file.filename or "document.txt", content, actor.username)


@router.post("/knowledge/evaluate")
def evaluate_knowledge(
    body: KnowledgeEvaluation,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    """Measured hit rate / MRR of the retriever on the local corpus."""
    from backend.ai_assistant.rag.knowledge_engine import evaluate_retrieval

    return evaluate_retrieval(db, [case.model_dump() for case in body.cases], top_k=body.top_k, compare_modes=body.compare_modes)
