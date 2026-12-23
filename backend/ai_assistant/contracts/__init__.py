"""Unified AI contract registry (Phase AI-1).

This package standardizes communication between AI components without
duplicating existing contracts: `backend/contracts/*` remains the source of
truth for assistant, mission and agent contracts, which are re-exported here.
"""

from backend.ai_assistant.contracts.agent import AgentEnvelope, AgentError, EnvelopeStatus
from backend.ai_assistant.contracts.assistant import (
    AssistantContext,
    AssistantDecision,
    AssistantMessage,
    AssistantSource,
    AssistantWarning,
)
from backend.ai_assistant.contracts.common import (
    EvidenceNature,
    ExecutionPhase,
    Freshness,
    PrivacyClass,
    VerificationStatus,
    assert_no_secret_keys,
    new_id,
    utcnow,
)
from backend.ai_assistant.contracts.context import SubAgentContextFact
from backend.ai_assistant.contracts.errors import ContractErrorDetail, ContractIssue
from backend.ai_assistant.contracts.intent import IntentDecisionV2
from backend.ai_assistant.contracts.memory import MemoryRecord
from backend.ai_assistant.contracts.mission import ApprovalStatus, MissionExecutionView, MissionPlan, MissionPlanStep, ResourceEstimate, TaskDependency
from backend.ai_assistant.contracts.provider import ModelRouteDecision, ProviderCapabilities, ProviderContract, ProviderUsage
from backend.ai_assistant.contracts.rag import Citation, RagDocument, RagSearchRequest, RagSearchResult, RetrievedChunk
from backend.ai_assistant.contracts.reasoning import Hypothesis, Inference, ObservedFact, ReasoningTrace, RecommendationItem
from backend.ai_assistant.contracts.registry import (
    CONTRACT_VERSION,
    CONTRACTS,
    CONTRACT_VERSIONS,
    get_contract,
    list_contracts,
    register,
    schema,
    serialize,
    validate_payload,
)

__all__ = [
    "CONTRACT_VERSION",
    "CONTRACTS",
    "CONTRACT_VERSIONS",
    "get_contract",
    "list_contracts",
    "register",
    "schema",
    "serialize",
    "validate_payload",
    "ExecutionPhase",
    "EvidenceNature",
    "Freshness",
    "VerificationStatus",
    "PrivacyClass",
    "assert_no_secret_keys",
    "new_id",
    "utcnow",
    "SubAgentContextFact",
    "ReasoningTrace",
    "ObservedFact",
    "Hypothesis",
    "Inference",
    "RecommendationItem",
    "IntentDecisionV2",
    "AssistantContext",
    "AssistantDecision",
    "AssistantMessage",
    "AssistantSource",
    "AssistantWarning",
    "MissionPlan",
    "MissionPlanStep",
    "ResourceEstimate",
    "TaskDependency",
    "MissionExecutionView",
    "ApprovalStatus",
    "AgentEnvelope",
    "AgentError",
    "EnvelopeStatus",
    "ProviderContract",
    "ProviderCapabilities",
    "ProviderUsage",
    "ModelRouteDecision",
    "MemoryRecord",
    "RagDocument",
    "RagSearchRequest",
    "RagSearchResult",
    "RetrievedChunk",
    "Citation",
    "ContractIssue",
    "ContractErrorDetail",
]
