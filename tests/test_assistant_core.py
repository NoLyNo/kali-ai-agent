"""AI Assistant Engine Phase 1: Assistant Core + Conversation Manager."""

from __future__ import annotations


def test_assistant_chat_creates_and_continues_conversation(client, auth_headers):
    first = client.post("/api/v1/assistant/chat", json={"message": "bonjour, que peux-tu faire ?"}, headers=auth_headers)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["conversation_id"]
    assert body["intent"] == "GENERAL_ASSISTANCE"
    assert body["mode"] == "general"
    assert body["format"] == "conversational"
    assert body["provider"] == "local_rules"  # works without any LLM
    assert body["answer"] and body["sources"]
    conversation_id = body["conversation_id"]

    second = client.post(
        "/api/v1/assistant/chat",
        json={"message": "Et les vulnérabilités ?", "conversation_id": conversation_id, "mode": "security_analyst"},
        headers=auth_headers,
    )
    assert second.status_code == 200, second.text
    assert second.json()["conversation_id"] == conversation_id
    assert second.json()["mode"] == "security_analyst"

    convo = client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).json()
    assert [m["role"] for m in convo["messages"]] == ["user", "assistant", "user", "assistant"]


def test_intent_engine_covers_the_16_intents():
    import pytest

    from backend.ai_assistant.core.intent_engine import intent_engine

    cases = {
        "découverte des hôtes du réseau": "NETWORK_DISCOVERY",
        "analyse la topologie du réseau": "NETWORK_ANALYSIS",
        "surveille la disponibilité du switch": "NETWORK_MONITORING",
        "audit de sécurité complet": "SECURITY_AUDIT",
        "corrèle les vulnérabilités CVE": "VULNERABILITY_ANALYSIS",
        "sauvegarde la configuration du routeur": "CONFIGURATION_AUDIT",
        "génère une configuration ACL pour le switch": "CONFIGURATION_GENERATION",
        "analyse cet incident": "INCIDENT_ANALYSIS",
        "réponds à l'incident et contiens-le": "INCIDENT_RESPONSE",
        "chasse aux menaces avec cet IOC": "THREAT_HUNTING",
        "analyse le pare-feu": "FIREWALL_ANALYSIS",
        "audit de l'active directory": "ACTIVE_DIRECTORY_AUDIT",
        "génère un rapport d'audit": "REPORT_GENERATION",
        "comment durcir SSH ?": "KNOWLEDGE_QUERY",
        "bonjour, que peux-tu faire ?": "GENERAL_ASSISTANCE",
    }
    for message, expected in cases.items():
        decision = intent_engine.classify(message)
        assert decision.intent.value == expected, (message, decision.intent.value, decision.scores)
        assert 0 < decision.confidence <= 0.95

    unknown = intent_engine.classify("blabla")
    assert unknown.intent.value == "UNKNOWN"
    assert unknown.confidence == 0.0

    mission_ready = intent_engine.classify("découverte des hôtes")
    assert mission_ready.requires_mission is True
    assert mission_ready.mission_intent == "discovery"
    assert intent_engine.classify("comment durcir SSH ?").requires_mission is False


def test_unknown_intent_asks_for_clarification(client, auth_headers):
    res = client.post("/api/v1/assistant/chat", json={"message": "blabla"}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["intent"] == "UNKNOWN"
    assert "Précisez" in body["answer"]
    assert body["provider"] == "local_rules"


def test_context_manager_bounds_and_dates(client, auth_headers):
    from backend.ai_assistant.core.context_manager import context_manager
    from backend.ai_assistant.core.intent_engine import intent_engine
    from backend.contracts.assistant import AssistantRequest
    from backend.database.base import get_session_factory

    db = get_session_factory()()
    try:
        decision = intent_engine.classify("comment durcir SSH ?")
        context = context_manager.build(db, AssistantRequest(message="comment durcir SSH ?"), decision)
        payload = context.to_dict()
        assert payload["history_messages"] == 0
        assert len(context.knowledge) <= context_manager.MAX_KNOWLEDGE_EXTRACTS
        assert sum(len(k["text"]) for k in context.knowledge) <= context_manager.MAX_KNOWLEDGE_CHARS
        assert "infrastructure" in payload
    finally:
        db.close()


def test_provider_metrics_record_real_calls_and_fallback(monkeypatch):
    from backend.ai_assistant.providers.provider_manager import provider_manager
    from backend.knowledge.provider_metrics import provider_metrics

    provider_metrics.reset()

    class BrokenProvider:
        kind = "broken_test"
        model = "broken-1"

        def complete(self, system: str, prompt: str) -> str:
            raise RuntimeError("quota dépassé (test)")

    monkeypatch.setattr(provider_manager, "resolve", lambda name, db=None: BrokenProvider())
    outcome = provider_manager.complete("system", "question", provider_name="broken")
    assert outcome.fallback is True
    assert outcome.provider == "local_rules"
    assert "quota" in (outcome.error or "")
    assert outcome.latency_ms >= 0

    snapshot = provider_metrics.snapshot()
    assert snapshot["broken_test"]["calls"] == 1
    assert snapshot["broken_test"]["errors"] == 1
    assert "quota" in snapshot["broken_test"]["last_error"]


def test_assistant_chat_records_provider_metrics(client, auth_headers):
    res = client.post("/api/v1/assistant/chat", json={"message": "bonjour, que peux-tu faire ?"}, headers=auth_headers)
    assert res.status_code == 200
    payload = client.get("/api/v1/assistant/providers", headers=auth_headers).json()
    assert "metrics" in payload
    assert payload["metrics"]["local_rules"]["calls"] >= 1
    assert payload["metrics"]["local_rules"]["avg_latency_ms"] >= 0
    assert all("api_key" not in p for p in payload["providers"])


def test_openai_compatible_request_is_bounded(monkeypatch):
    from backend.knowledge import providers as providers_module

    captured: dict = {}

    class FakeResp:
        status_code = 200
        text = ""

        def json(self):
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake_post(url, **kwargs):
        captured.update(url=url, **kwargs)
        return FakeResp()

    monkeypatch.setattr(providers_module.httpx, "post", fake_post)
    provider = providers_module.OpenAIProvider(api_key="k-123456789", model="m", base_url="https://example.invalid/v1", kind="groq")
    assert provider.complete("sys", "q") == "ok"
    assert captured["json"]["max_tokens"] == 1024
    assert captured["url"] == "https://example.invalid/v1/chat/completions"


def test_reasoning_previews_mission_without_creating_it(client, auth_headers):
    from backend.database.base import get_session_factory
    from backend.database.models import Mission

    db = get_session_factory()()
    try:
        before = db.query(Mission).count()
    finally:
        db.close()

    res = client.post("/api/v1/assistant/chat", json={"message": "découverte de 127.0.0.1"}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["reasoning"]["proposed_action"] == "create_mission"
    assert body["plan_preview"]["executed"] is False
    assert body["plan_preview"]["target"] == "127.0.0.1"
    assert body["plan_preview"]["tasks"]
    assert body["reasoning"]["hypotheses"]
    assert "non exécuté" in body["answer"]

    db = get_session_factory()()
    try:
        assert db.query(Mission).count() == before  # nothing created by the assistant
    finally:
        db.close()


def test_reasoning_asks_for_missing_target(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "découverte du réseau"}, headers=auth_headers).json()
    assert body["reasoning"]["proposed_action"] == "clarify"
    assert any("cible" in item for item in body["reasoning"]["missing_information"])
    assert "Précisez la cible" in body["answer"]
    assert body["provider"] == "local_rules"


def test_reasoning_refuses_out_of_scope_target(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "analyse le réseau 203.0.113.7"}, headers=auth_headers).json()
    assert body["reasoning"]["proposed_action"] == "refuse"
    assert body["reasoning"]["contradictions"]
    assert "périmètre" in body["answer"].lower()


def test_configuration_generation_is_only_a_proposal(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "génère une configuration ACL pour le switch cisco"}, headers=auth_headers).json()
    assert body["reasoning"]["proposed_action"] == "propose_configuration"
    assert body["answer"].startswith("Proposition uniquement")


def test_assistant_submits_a_mission_only_on_explicit_request(client, auth_headers):
    implicit = client.post("/api/v1/assistant/chat", json={"message": "découverte de 127.0.0.1"}, headers=auth_headers).json()
    assert implicit["mission_id"] is None

    explicit = client.post(
        "/api/v1/assistant/chat",
        json={"message": "découverte de 127.0.0.1", "execute_mission": True},
        headers=auth_headers,
    )
    assert explicit.status_code == 200, explicit.text
    body = explicit.json()
    assert body["mission_id"]
    assert body["mission_status"] in {"READY", "WAITING_APPROVAL"}
    assert "Mission créée" in body["answer"]
    mission = client.get(f"/api/v1/missions/{body['mission_id']}", headers=auth_headers).json()
    assert mission["scope"] == "127.0.0.1"


def test_assistant_can_run_a_mission_when_asked(client, auth_headers):
    import time

    res = client.post(
        "/api/v1/assistant/chat",
        json={"message": "découverte de 127.0.0.1", "execute_mission": True, "run_mission": True},
        headers=auth_headers,
    )
    body = res.json()
    assert body["mission_id"]
    if body["mission_status"] == "RUNNING":
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if not client.get("/api/v1/missions/runner-status", headers=auth_headers).json()["running"]:
                break
            time.sleep(0.5)
        mission = client.get(f"/api/v1/missions/{body['mission_id']}", headers=auth_headers).json()
        assert mission["status"] == "COMPLETED", mission


def test_response_synthesizer_separates_natures():
    from backend.ai_assistant.core.response_synthesizer import synthesize

    trace = {
        "observed_facts": [{"statement": "port 445 ouvert"}],
        "hypotheses": [{"statement": "SMB mal configuré", "confidence": 0.4}],
        "recommendations": [{"action": "restreindre 445 au réseau admin", "priority": "P2"}],
        "missing_information": ["version SMB"],
    }
    result = synthesize("Analyse SMB.", format="diagnostic", reasoning_trace=trace, sources=["doc SMB (interne)"], uncertainty=["version SMB inconnue"])
    assert result["format"] == "diagnostic"
    assert "Hypothèses à vérifier" in result["answer"]
    assert "Recommandations (aucune action exécutée)" in result["answer"]
    assert "restreindre 445" in result["answer"]
    assert "Incertitudes" in result["answer"]
    assert result["structured"]["facts"] == ["port 445 ouvert"]

    # Sources already present in the answer are not duplicated.
    with_sources = synthesize("Texte. Sources utilisées:\n- doc", format="analysis", sources=["doc"])
    assert with_sources["answer"].count("Sources") == 1

    # Conversational format adds no sections.
    plain = synthesize("Bonjour.", format="conversational", reasoning_trace=trace)
    assert plain["answer"] == "Bonjour."


def test_chat_response_exposes_format_and_structure(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "comment durcir SSH ?"}, headers=auth_headers).json()
    assert body["format"] == "recommendation"
    structure = body["context_summary"]["response_structure"]
    assert structure["format"] == "recommendation"
    assert "recommendations" in structure


def test_assistant_input_validation(client, auth_headers):
    too_long = client.post("/api/v1/assistant/chat", json={"message": "x" * 4001}, headers=auth_headers)
    assert too_long.status_code == 422
    bad_mode = client.post("/api/v1/assistant/chat", json={"message": "test mode", "mode": "hacker"}, headers=auth_headers)
    assert bad_mode.status_code == 422


def test_assistant_delete_conversation_is_audited(client, auth_headers):
    created = client.post("/api/v1/assistant/chat", json={"message": "Conversation à supprimer"}, headers=auth_headers).json()
    conversation_id = created["conversation_id"]
    deleted = client.delete(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted_messages"] == 2
    remaining = client.get(f"/api/v1/assistant/conversations/{conversation_id}", headers=auth_headers).json()["messages"]
    assert remaining == []
    logs = client.get("/api/v1/audit-logs?limit=200", headers=auth_headers).json()
    assert any(entry["action"] == "assistant.conversation_delete" for entry in logs)


def test_assistant_status_providers_models_memory_tools(client, auth_headers):
    status = client.get("/api/v1/assistant/status", headers=auth_headers).json()
    assert status["providers_total"] == 8
    assert len(status["modes"]) == 8
    assert "resources" in status and "mission_runner" in status

    providers = client.get("/api/v1/assistant/providers", headers=auth_headers).json()["providers"]
    assert {p["name"] for p in providers} >= {"local", "gemini", "groq"}
    assert all("api_key" not in p for p in providers)

    models = client.get("/api/v1/assistant/models", headers=auth_headers).json()["models"]
    assert any(m["provider"] == "local" for m in models)

    memory = client.get("/api/v1/assistant/memory", headers=auth_headers).json()
    assert {"conversation", "operational", "knowledge"} <= set(memory)

    tools = client.get("/api/v1/assistant/tools", headers=auth_headers).json()
    assert tools["counts"]["total"] >= 20
    assert "read" in tools["user_permissions"]
