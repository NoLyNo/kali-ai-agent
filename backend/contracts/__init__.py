"""Pydantic contracts for the hybrid orchestration engine (Phase 1).

These contracts are additive: the existing agents keep their dataclass
interface and are adapted through `BaseAgentContract.from_legacy`.
"""

from backend.contracts.agents import AgentCapability, BaseAgentContract
from backend.contracts.assistant import AssistantIntent, AssistantMode, AssistantRequest, AssistantResponse
from backend.contracts.messages import AgentEvent, AgentMessage
from backend.contracts.missions import MissionStatus, assert_transition, can_transition
from backend.contracts.tasks import AgentResult, AgentTask

__all__ = [
    "AgentCapability",
    "BaseAgentContract",
    "AgentEvent",
    "AgentMessage",
    "MissionStatus",
    "can_transition",
    "assert_transition",
    "AgentTask",
    "AgentResult",
    "AssistantMode",
    "AssistantIntent",
    "AssistantRequest",
    "AssistantResponse",
]
