"""Phase 8 of the orchestration plan: conversation memory + memory overview."""


def test_chat_persists_conversation_memory(client, auth_headers):
    first = client.post("/api/v1/ai/chat", json={"message": "Comment durcir SSH ?"}, headers=auth_headers)
    assert first.status_code == 200, first.text
    conversation_id = first.json()["conversation_id"]
    assert conversation_id

    second = client.post(
        "/api/v1/ai/chat",
        json={"message": "Et pour Telnet ?", "conversation_id": conversation_id},
        headers=auth_headers,
    )
    assert second.status_code == 200, second.text
    assert second.json()["conversation_id"] == conversation_id

    # A different conversation is isolated.
    other = client.post("/api/v1/ai/chat", json={"message": "Autre sujet : VLAN ?"}, headers=auth_headers)
    assert other.json()["conversation_id"] != conversation_id

    convo = client.get(f"/api/v1/ai/conversations/{conversation_id}", headers=auth_headers)
    assert convo.status_code == 200
    roles = [m["role"] for m in convo.json()["messages"]]
    assert roles == ["user", "assistant", "user", "assistant"]

    listed = client.get("/api/v1/ai/conversations", headers=auth_headers).json()["conversations"]
    assert any(c["conversation_id"] == conversation_id for c in listed)


def test_memory_overview_three_layers(client, auth_headers):
    from backend.database.base import get_session_factory
    from backend.network.topology import upsert_host

    db = get_session_factory()()
    try:
        upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
    finally:
        db.close()
    client.post("/api/v1/ai/chat", json={"message": "Résumé de l'état du réseau ?"}, headers=auth_headers)
    res = client.get("/api/v1/ai/memory", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert {"conversation", "operational", "knowledge"} <= set(body)
    assert body["conversation"]["messages"] >= 2
    assert body["conversation"]["conversations"] >= 1
    assert body["operational"]["hosts"] >= 1
    assert body["conversation"]["bounded_history"]["max_messages"] > 0
    assert "8 Go" in body["note"]
