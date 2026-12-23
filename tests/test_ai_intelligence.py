"""AI-2: Intent V2 (aliases, multi-intent, ambiguity) and dated context facts."""

from __future__ import annotations

from backend.contracts.assistant import AssistantIntent
from backend.database.base import get_session_factory
from backend.network.topology import upsert_host


def test_aliases_map_to_existing_intents_without_duplicates():
    from backend.ai_assistant.intelligence.intent_v2 import ALIASES, ALIAS_KEYWORDS, IntentV2Engine

    decision = IntentV2Engine().detect("identifie les équipements du réseau")
    assert "EQUIPMENT_IDENTIFICATION" in decision.matched_aliases
    assert decision.detection_method == "aliases"
    assert decision.authorizes_operation is False
    # Every alias maps to a real existing intent and has keywords.
    assert set(ALIASES.values()) <= set(AssistantIntent)
    assert set(ALIASES) == set(ALIAS_KEYWORDS)


def test_primary_intent_is_preserved():
    from backend.ai_assistant.intelligence.intent_v2 import IntentV2Engine

    decision = IntentV2Engine().detect("découverte de 127.0.0.1")
    assert decision.primary_intent.value == "NETWORK_DISCOVERY"
    assert decision.clarification_required is False
    assert decision.matched_aliases == []


def test_ambiguity_requires_clarification():
    from backend.ai_assistant.intelligence.intent_v2 import IntentV2Engine

    decision = IntentV2Engine().detect("surveillance des vulnérabilités")
    assert decision.ambiguity is True
    assert decision.clarification_required is True
    assert decision.clarification_question
    assert len(decision.secondary_intents) >= 1


def test_unknown_intent_falls_back_safely():
    from backend.ai_assistant.intelligence.intent_v2 import IntentV2Engine

    decision = IntentV2Engine().detect("blabla")
    assert decision.primary_intent.value == "UNKNOWN"
    assert decision.clarification_required is True
    assert "Précisez" in (decision.clarification_question or "")


def test_intent_catalog_is_complete():
    from backend.ai_assistant.intelligence.intent_v2 import INTENT_AGENTS, INTENT_CAPABILITIES, intent_catalog

    catalog = intent_catalog()
    intents = [entry["intent"] for entry in catalog]
    assert len(intents) == len(set(intents)) == 16  # 15 + UNKNOWN
    assert INTENT_AGENTS[AssistantIntent.NETWORK_DISCOVERY] == ["NetworkDiscoveryAgent"]
    assert "cve_correlation" in INTENT_CAPABILITIES[AssistantIntent.VULNERABILITY_ANALYSIS]


def test_context_facts_are_dated_and_sourced(client, auth_headers):
    db = get_session_factory()()
    try:
        upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
    finally:
        db.close()
    body = client.post("/api/v1/assistant/chat", json={"message": "bonjour, que peux-tu faire ?"}, headers=auth_headers).json()
    summary = body["context_summary"]["facts_summary"]
    assert summary["count"] >= 1
    assert "database:hosts" in summary["sources"]
    # Freshness is explicit: never assumed current.
    assert set(summary["by_freshness"]) <= {"CURRENT", "RECENT", "STALE", "UNKNOWN"}


def test_ambiguous_request_asks_for_clarification(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "surveillance des vulnérabilités"}, headers=auth_headers).json()
    assert body["context_summary"]["ambiguity"] is True
    assert "Précisez" in body["answer"] or "plausibles" in body["answer"]


def test_reasoning_trace_is_structured_and_auditable(client, auth_headers):
    body = client.post("/api/v1/assistant/chat", json={"message": "découverte de 127.0.0.1"}, headers=auth_headers).json()
    trace = body["reasoning"]["trace"]
    assert trace["objective"]
    assert "chain_of_thought" not in trace
    assert trace["hypotheses"]
    assert all(0 <= h["confidence"] <= 1 for h in trace["hypotheses"])
    assert trace["recommendations"] and all(r["requires_approval"] for r in trace["recommendations"])
    assert trace["verification"]["scope_authorized"] is True
    assert trace["verification"]["tool_checks"]
    assert any("non testée" in item for item in trace["verification"]["not_verified"])
    assert any("Étape d'analyse" in inference["statement"] for inference in trace["inferences"])


def test_reasoning_root_cause_from_real_facts(client, auth_headers):
    db = get_session_factory()()
    try:
        upsert_host(db, {"ip": "127.0.0.1", "status": "down", "discovery_source": "test_fixture"})
    finally:
        db.close()
    body = client.post("/api/v1/assistant/chat", json={"message": "analyse cet incident réseau"}, headers=auth_headers).json()
    trace = body["reasoning"]["trace"]
    statements = " ".join(h["statement"] for h in trace["hypotheses"]).lower()
    assert "cause probable" in statements
    assert "indisponible" in statements
    assert trace["inferences"]
    assert trace["verification"]


def test_intents_endpoint(client, auth_headers):
    body = client.get("/api/v1/assistant/intents", headers=auth_headers).json()
    assert len(body["intents"]) == 16
    assert "aucun doublon" in body["note"]
