"""Phase 9: the 8 specialized assistant modes (context scoping, never permissions)."""

from __future__ import annotations

from backend.contracts.assistant import AssistantIntent
from backend.database.base import get_session_factory


def test_mode_profiles_are_complete_and_never_grant_permissions():
    from backend.ai_assistant.modes import all_profiles, get_profile

    profiles = all_profiles()
    assert len(profiles) == 8
    assert {p["mode"] for p in profiles} == {"general", "network_admin", "security_analyst", "soc_analyst", "red_team", "blue_team", "purple_team", "expert"}
    assert all(p["grants_permissions"] is False for p in profiles)

    expert = get_profile("expert")
    assert expert.intents is None  # all intents
    assert expert.max_knowledge_extracts > get_profile("soc_analyst").max_knowledge_extracts
    assert get_profile("general").allows(AssistantIntent.NETWORK_DISCOVERY)
    assert not get_profile("soc_analyst").allows(AssistantIntent.NETWORK_DISCOVERY)
    # Greetings/clarifications are always allowed regardless of mode.
    assert get_profile("soc_analyst").allows(AssistantIntent.GENERAL_ASSISTANCE)


def test_mode_restricts_intent_without_executing(client, auth_headers):
    body = client.post(
        "/api/v1/assistant/chat",
        json={"message": "découverte de 127.0.0.1", "mode": "soc_analyst"},
        headers=auth_headers,
    ).json()
    assert body["reasoning"]["proposed_action"] == "clarify"
    assert "ne couvre pas" in body["answer"]
    assert body["plan_preview"] is None
    assert body["mission_id"] is None
    assert body["mode"] == "soc_analyst"


def test_mode_allows_relevant_intent(client, auth_headers):
    body = client.post(
        "/api/v1/assistant/chat",
        json={"message": "découverte de 127.0.0.1", "mode": "network_admin"},
        headers=auth_headers,
    ).json()
    assert body["reasoning"]["proposed_action"] == "create_mission"
    assert body["plan_preview"] is not None
    assert body["plan_preview"]["executed"] is False


def test_expert_mode_context_is_deeper_but_bounded(client, auth_headers):
    from backend.ai_assistant.core.context_manager import context_manager
    from backend.ai_assistant.core.intent_engine import intent_engine
    from backend.ai_assistant.modes import get_profile
    from backend.contracts.assistant import AssistantRequest

    client.post("/api/v1/knowledge/documents", json={"title": "Mode test SSH", "source": "modes", "content": "Durcir SSH : clés ed25519, désactiver les mots de passe."}, headers=auth_headers)

    db = get_session_factory()()
    try:
        decision = intent_engine.classify("comment durcir SSH ?")
        request = AssistantRequest(message="comment durcir SSH ?")
        soc = context_manager.build(db, request, decision, profile=get_profile("soc_analyst"))
        expert = context_manager.build(db, request, decision, profile=get_profile("expert"))
        assert len(soc.knowledge) <= get_profile("soc_analyst").max_knowledge_extracts
        assert len(expert.knowledge) <= get_profile("expert").max_knowledge_extracts
        assert sum(len(k["text"]) for k in expert.knowledge) <= get_profile("expert").max_knowledge_chars
    finally:
        db.close()
