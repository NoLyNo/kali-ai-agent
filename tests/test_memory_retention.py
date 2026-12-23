"""AI-6: memory freshness, retention purge and controlled corrections."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.database.base import get_session_factory
from backend.database.models import ConversationMessage, KnowledgeDocument
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_freshness_report_flags_stale_documents(client, auth_headers):
    db = get_session_factory()()
    try:
        document = KnowledgeDocument(title="Doc périmée test", source="test", content="contenu ancien", version="1")
        document.created_at = datetime.now(timezone.utc) - timedelta(days=200)
        document.updated_at = datetime.now(timezone.utc) - timedelta(days=200)
        db.add(document)
        db.commit()
        document_id = document.id
    finally:
        db.close()

    body = client.get("/api/v1/assistant/memory", headers=auth_headers).json()
    freshness = body["freshness"]
    assert freshness["stale_threshold_days"] == 90
    assert freshness["stale_documents_count"] >= 1
    assert "Doc périmée test" in freshness["stale_documents"]
    assert freshness["retention_days"] >= 1

    db = get_session_factory()()
    try:
        db.query(KnowledgeDocument).filter(KnowledgeDocument.id == document_id).delete()
        db.commit()
    finally:
        db.close()


def test_hygiene_dry_run_then_real_purge_is_audited(client, auth_headers):
    created = client.post("/api/v1/assistant/chat", json={"message": "conversation ancienne à purger"}, headers=auth_headers).json()
    conversation_id = created["conversation_id"]
    db = get_session_factory()()
    try:
        old = datetime.now(timezone.utc) - timedelta(days=200)
        for row in db.query(ConversationMessage).filter(ConversationMessage.conversation_id == conversation_id).all():
            row.created_at = old
        db.commit()
    finally:
        db.close()

    dry = client.post("/api/v1/assistant/memory/hygiene?older_than_days=90&dry_run=true", headers=auth_headers).json()
    assert dry["dry_run"] is True
    assert dry["purge"]["messages"] >= 2
    assert dry["purge"]["deleted"] == 0
    assert "freshness" in dry

    real = client.post("/api/v1/assistant/memory/hygiene?older_than_days=90&dry_run=false", headers=auth_headers).json()
    assert real["purge"]["deleted"] >= 2

    logs = client.get("/api/v1/audit-logs?limit=300", headers=auth_headers).json()
    assert any(entry["action"] == "memory.hygiene" for entry in logs)


def test_correction_is_audited_and_owner_controlled(client, auth_headers):
    created = client.post("/api/v1/assistant/chat", json={"message": "fait erroné à corriger"}, headers=auth_headers).json()
    conversation_id = created["conversation_id"]
    messages = client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).json()["messages"]
    user_message = next(m for m in messages if m["role"] == "user")

    corrected = client.patch(
        f"/api/v1/assistant/conversations/{conversation_id}/messages/{user_message['id']}",
        json={"corrected_content": "fait corrigé après vérification"},
        headers=auth_headers,
    )
    assert corrected.status_code == 200, corrected.text
    body = corrected.json()
    assert body["corrected"] is True
    assert body["old_hash"] != body["new_hash"]
    messages = client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).json()["messages"]
    assert any(m["content"] == "fait corrigé après vérification" for m in messages)

    missing = client.patch(f"/api/v1/assistant/conversations/{conversation_id}/messages/doesnotexist", json={"corrected_content": "x"}, headers=auth_headers)
    assert missing.status_code == 404
    too_long = client.patch(f"/api/v1/assistant/conversations/{conversation_id}/messages/{user_message['id']}", json={"corrected_content": "x" * 8001}, headers=auth_headers)
    assert too_long.status_code == 422

    # A viewer who does not own the conversation cannot correct it.
    create_user("viewer_memory", "viewer")
    viewer = _auth(client, "viewer_memory", "ViewerPassword123!")
    denied = client.patch(
        f"/api/v1/assistant/conversations/{conversation_id}/messages/{user_message['id']}",
        json={"corrected_content": "tentative non autorisée"},
        headers=viewer,
    )
    assert denied.status_code == 403

    logs = client.get("/api/v1/audit-logs?limit=300", headers=auth_headers).json()
    assert any(entry["action"] == "memory.correction" for entry in logs)
