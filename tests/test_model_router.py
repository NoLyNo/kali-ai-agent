"""AI-5: deterministic model router, privacy policy and provider health."""

from __future__ import annotations


def test_security_decisions_are_deterministic():
    from backend.ai_assistant.intelligence.model_router import model_router

    decision = model_router.route("security_decision")
    assert decision.deterministic_policy_required is True
    assert decision.provider_id == "local"
    assert "jamais un LLM" in decision.reason


def test_privacy_local_only_blocks_external():
    from backend.ai_assistant.intelligence.model_router import enforce_privacy, model_router

    effective, note = enforce_privacy("openai")
    assert effective == "local"
    assert "local_only" in (note or "")
    assert enforce_privacy("ollama") == ("ollama", None)  # local network provider
    assert enforce_privacy(None) == (None, None)
    assert enforce_privacy("local") == ("local", None)

    decision = model_router.route("reasoning", requires_privacy=True)
    assert decision.privacy.value == "local_only"
    assert "local_only" in decision.reason


def test_router_prefers_configured_provider_by_measured_latency(monkeypatch):
    from backend.ai_assistant.intelligence import model_router as router_module
    from backend.knowledge.provider_metrics import provider_metrics

    monkeypatch.setattr(
        router_module,
        "available_providers",
        lambda db=None: [
            {"name": "local", "model": "deterministic-rag-rules-v1", "configured": True},
            {"name": "openai", "model": "gpt-test", "configured": True},
            {"name": "groq", "model": "groq-test", "configured": True},
            {"name": "anthropic", "model": "claude-test", "configured": False},
        ],
    )
    provider_metrics.reset()
    provider_metrics.record("openai", 500.0, True)
    provider_metrics.record("groq", 120.0, True)
    decision = router_module.model_router.route("reasoning")
    assert decision.provider_id == "groq"  # lowest measured latency
    assert "latence mesurée" in decision.reason
    assert decision.privacy.value == "external_allowed"


def test_external_allowed_policy_permits_external_when_explicit(monkeypatch):
    from backend.ai_assistant.intelligence import model_router as router_module
    from backend.core.config import get_settings

    monkeypatch.setenv("AI_PRIVACY_POLICY", "external_allowed")
    get_settings.cache_clear()
    try:
        monkeypatch.setattr(
            router_module,
            "available_providers",
            lambda db=None: [
                {"name": "local", "model": "l", "configured": True},
                {"name": "mistral", "model": "m", "configured": True},
            ],
        )
        decision = router_module.model_router.route("reasoning", requires_privacy=True)
        assert decision.provider_id == "mistral"
        effective, note = router_module.enforce_privacy("mistral")
        assert effective == "mistral" and note is None
    finally:
        monkeypatch.delenv("AI_PRIVACY_POLICY", raising=False)
        get_settings.cache_clear()


def test_router_status_endpoint(client, auth_headers):
    body = client.get("/api/v1/assistant/router/status", headers=auth_headers).json()
    assert body["privacy_policy"] in {"local_only", "external_allowed"}
    assert len(body["routes"]) == 5
    assert {route["capability"] for route in body["routes"]} == {"classification", "reasoning", "long_context", "private", "security_decision"}
    assert body["local_providers"] == ["local", "ollama"]
