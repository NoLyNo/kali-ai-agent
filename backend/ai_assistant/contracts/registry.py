"""Central contract registry: names, versions, JSON schemas and validation helpers.

No business logic lives here: the registry only maps names to Pydantic models and
provides safe (de)serialization utilities.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

CONTRACT_VERSION = "2.0"
CONTRACTS: dict[str, type[BaseModel]] = {}
CONTRACT_VERSIONS: dict[str, str] = {}


def register(name: str, model: type[BaseModel], version: str = CONTRACT_VERSION) -> None:
    if name in CONTRACTS:
        raise ValueError(f"Duplicate contract name: {name}")
    CONTRACTS[name] = model
    CONTRACT_VERSIONS[name] = version


def _register_all() -> None:
    from backend.ai_assistant.contracts.agent import AgentEnvelope
    from backend.ai_assistant.contracts.assistant import AssistantContext, AssistantDecision, AssistantSource, AssistantWarning
    from backend.ai_assistant.contracts.assistant import AssistantMessage as AssistantMessageV2
    from backend.ai_assistant.contracts.context import SubAgentContextFact
    from backend.ai_assistant.contracts.errors import ContractErrorDetail, ContractIssue
    from backend.ai_assistant.contracts.intent import IntentDecisionV2
    from backend.ai_assistant.contracts.memory import MemoryRecord
    from backend.ai_assistant.contracts.mission import MissionExecutionView, MissionPlan, MissionPlanStep, ResourceEstimate
    from backend.ai_assistant.contracts.provider import ModelRouteDecision, ProviderContract, ProviderUsage
    from backend.ai_assistant.contracts.rag import Citation, RagDocument, RagSearchRequest, RagSearchResult, RetrievedChunk
    from backend.ai_assistant.contracts.reasoning import ReasoningTrace

    catalog: dict[str, type[BaseModel]] = {
        "AssistantContext": AssistantContext,
        "AssistantDecision": AssistantDecision,
        "AssistantMessage": AssistantMessageV2,
        "AssistantSource": AssistantSource,
        "AssistantWarning": AssistantWarning,
        "IntentDecisionV2": IntentDecisionV2,
        "SubAgentContextFact": SubAgentContextFact,
        "ReasoningTrace": ReasoningTrace,
        "MissionPlan": MissionPlan,
        "MissionPlanStep": MissionPlanStep,
        "ResourceEstimate": ResourceEstimate,
        "MissionExecutionView": MissionExecutionView,
        "AgentEnvelope": AgentEnvelope,
        "ProviderContract": ProviderContract,
        "ProviderUsage": ProviderUsage,
        "ModelRouteDecision": ModelRouteDecision,
        "MemoryRecord": MemoryRecord,
        "RagDocument": RagDocument,
        "RagSearchRequest": RagSearchRequest,
        "RagSearchResult": RagSearchResult,
        "RetrievedChunk": RetrievedChunk,
        "Citation": Citation,
        "ContractIssue": ContractIssue,
        "ContractErrorDetail": ContractErrorDetail,
    }
    for name, model in catalog.items():
        register(name, model)


def get_contract(name: str) -> type[BaseModel]:
    if name not in CONTRACTS:
        raise KeyError(f"Unknown contract: {name}")
    return CONTRACTS[name]


def list_contracts() -> list[dict[str, str]]:
    return [
        {"name": name, "version": CONTRACT_VERSIONS[name], "module": model.__module__}
        for name, model in sorted(CONTRACTS.items())
    ]


def validate_payload(name: str, payload: dict[str, Any]) -> BaseModel:
    return get_contract(name).model_validate(payload)


def serialize(name: str, instance: BaseModel) -> dict[str, Any]:
    model = get_contract(name)
    if not isinstance(instance, model):
        raise TypeError(f"{type(instance).__name__} is not a {name}")
    return instance.model_dump(mode="json")


def schema(name: str) -> dict[str, Any]:
    return get_contract(name).model_json_schema()


_register_all()
