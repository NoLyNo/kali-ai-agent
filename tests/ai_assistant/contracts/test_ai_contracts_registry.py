"""AI-1: contract registry integrity, schemas and (de)serialization."""

from __future__ import annotations

import pytest

from backend.ai_assistant.contracts import (
    CONTRACT_VERSION,
    CONTRACTS,
    get_contract,
    list_contracts,
    register,
    schema,
    serialize,
    validate_payload,
)


def test_registry_contains_all_contracts_without_duplicates():
    assert CONTRACT_VERSION == "2.0"
    assert len(CONTRACTS) >= 20
    names = [entry["name"] for entry in list_contracts()]
    assert len(names) == len(set(names))
    for required in (
        "AssistantContext", "AssistantDecision", "IntentDecisionV2", "SubAgentContextFact",
        "ReasoningTrace", "MissionPlan", "MissionPlanStep", "MissionExecutionView",
        "AgentEnvelope", "ProviderContract", "MemoryRecord", "RagDocument",
        "RagSearchRequest", "RagSearchResult", "RetrievedChunk", "Citation",
    ):
        assert required in names, required


def test_registry_rejects_duplicate_names():
    with pytest.raises(ValueError):
        register("AssistantContext", get_contract("AssistantContext"))


def test_registry_schemas_are_generated_and_serializable():
    for entry in list_contracts():
        json_schema = schema(entry["name"])
        assert isinstance(json_schema, dict)
        assert json_schema.get("properties") is not None, entry["name"]


def test_registry_validate_and_serialize_roundtrip():
    payload = {"content": "127.0.0.1 joignable", "category": "inventory", "source": "db:hosts"}
    fact = validate_payload("SubAgentContextFact", payload)
    serialized = serialize("SubAgentContextFact", fact)
    assert serialized["content"] == payload["content"]
    assert serialized["source"] == "db:hosts"
    assert "observed_at" in serialized
    with pytest.raises(TypeError):
        serialize("SubAgentContextFact", validate_payload("MemoryRecord", {"layer": "conversation", "content": "x", "source": "chat"}))


def test_registry_unknown_contract():
    with pytest.raises(KeyError):
        get_contract("DoesNotExist")
