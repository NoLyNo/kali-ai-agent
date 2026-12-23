"""Phase 7: Memory Manager - preferences, access control, retention."""

from __future__ import annotations

from backend.database.base import get_session_factory
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_preferences_crud_and_validation(client, auth_headers):
    put = client.put("/api/v1/assistant/preferences/mode", json={"value": "soc_analyst"}, headers=auth_headers)
    assert put.status_code == 200, put.text
    assert client.get("/api/v1/assistant/preferences", headers=auth_headers).json()["preferences"]["mode"] == "soc_analyst"

    invalid_value = client.put("/api/v1/assistant/preferences/mode", json={"value": "hacker"}, headers=auth_headers)
    assert invalid_value.status_code == 422
    forbidden_key = client.put("/api/v1/assistant/preferences/role", json={"value": "admin"}, headers=auth_headers)
    assert forbidden_key.status_code == 422  # cannot store permission-like keys

    deleted = client.delete("/api/v1/assistant/preferences/mode", headers=auth_headers)
    assert deleted.status_code == 200 and deleted.json()["deleted"] is True
    assert "mode" not in client.get("/api/v1/assistant/preferences", headers=auth_headers).json()["preferences"]


def test_conversation_access_control(client, auth_headers):
    create_user("alice_mem", "viewer")
    create_user("bob_mem", "viewer")
    alice = _auth(client, "alice_mem", "ViewerPassword123!")
    bob = _auth(client, "bob_mem", "ViewerPassword123!")

    created = client.post("/api/v1/assistant/chat", json={"message": "bonjour, que peux-tu faire ?"}, headers=alice).json()
    conversation_id = created["conversation_id"]

    assert client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=alice).status_code == 200
    assert client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=bob).status_code == 403
    assert client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).status_code == 200  # admin

    assert client.delete(f"/api/v1/assistant/conversations/{conversation_id}", headers=bob).status_code == 403
    bob_list = client.get("/api/v1/assistant/conversations", headers=bob).json()["conversations"]
    assert all(c["conversation_id"] != conversation_id for c in bob_list)
    alice_list = client.get("/api/v1/assistant/conversations", headers=alice).json()["conversations"]
    assert any(c["conversation_id"] == conversation_id for c in alice_list)

    assert client.delete(f"/api/v1/assistant/conversations/{conversation_id}", headers=alice).status_code == 200


def test_memory_retention_purge_dry_run_then_real(client, auth_headers):
    from datetime import datetime, timedelta, timezone

    from backend.database.models import ConversationMessage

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

    memory = client.get("/api/v1/assistant/memory", headers=auth_headers).json()
    assert memory["retention_days"] >= 1

    dry = client.post("/api/v1/assistant/memory/purge?older_than_days=90&dry_run=true", headers=auth_headers).json()
    assert dry["dry_run"] is True
    assert dry["messages"] >= 2
    assert dry["deleted"] == 0

    real = client.post("/api/v1/assistant/memory/purge?older_than_days=90&dry_run=false", headers=auth_headers).json()
    assert real["deleted"] >= 2
    assert client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).json()["messages"] == []

    logs = client.get("/api/v1/audit-logs?limit=300", headers=auth_headers).json()
    assert any(entry["action"] == "assistant.memory_purge" for entry in logs)
