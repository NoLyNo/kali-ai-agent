"""Contracts of the AI Assistant Engine (modes, intents, request/response)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class AssistantMode(str, Enum):
    GENERAL = "general"
    NETWORK_ADMIN = "network_admin"
    SECURITY_ANALYST = "security_analyst"
    SOC_ANALYST = "soc_analyst"
    RED_TEAM = "red_team"
    BLUE_TEAM = "blue_team"
    PURPLE_TEAM = "purple_team"
    EXPERT = "expert"


class AssistantIntent(str, Enum):
    NETWORK_DISCOVERY = "NETWORK_DISCOVERY"
    NETWORK_ANALYSIS = "NETWORK_ANALYSIS"
    NETWORK_MONITORING = "NETWORK_MONITORING"
    SECURITY_AUDIT = "SECURITY_AUDIT"
    VULNERABILITY_ANALYSIS = "VULNERABILITY_ANALYSIS"
    CONFIGURATION_AUDIT = "CONFIGURATION_AUDIT"
    CONFIGURATION_GENERATION = "CONFIGURATION_GENERATION"
    INCIDENT_ANALYSIS = "INCIDENT_ANALYSIS"
    INCIDENT_RESPONSE = "INCIDENT_RESPONSE"
    THREAT_HUNTING = "THREAT_HUNTING"
    FIREWALL_ANALYSIS = "FIREWALL_ANALYSIS"
    ACTIVE_DIRECTORY_AUDIT = "ACTIVE_DIRECTORY_AUDIT"
    REPORT_GENERATION = "REPORT_GENERATION"
    KNOWLEDGE_QUERY = "KNOWLEDGE_QUERY"
    GENERAL_ASSISTANCE = "GENERAL_ASSISTANCE"
    UNKNOWN = "UNKNOWN"


class ToolCallRequest(BaseModel):
    tool_id: str = Field(min_length=2, max_length=64)
    args: dict = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, max_length=32)
    reason: str = Field(default="", max_length=300)


class AssistantRequest(BaseModel):
    message: str = Field(min_length=2, max_length=4000)
    conversation_id: str | None = Field(default=None, max_length=32)
    mode: AssistantMode = AssistantMode.GENERAL
    provider: str | None = Field(default=None, max_length=32)
    use_rag: bool = True
    mission_context: str | None = Field(default=None, max_length=32)
    # Explicit opt-in: the assistant never creates or runs a mission by itself.
    execute_mission: bool = False
    run_mission: bool = False


class AssistantResponse(BaseModel):
    conversation_id: str
    intent: AssistantIntent
    mode: AssistantMode
    answer: str
    format: str = "conversational"  # conversational | analysis | report | action_plan | recommendation | diagnostic | executive
    sources: list[str] = Field(default_factory=list)
    evidence: list[dict] = Field(default_factory=list)
    mission_id: str | None = None
    mission_status: str | None = None
    provider: str
    model: str = ""
    intent_confidence: float = 0.0
    requires_mission: bool = False
    mission_intent: str | None = None
    context_summary: dict = Field(default_factory=dict)
    reasoning: dict = Field(default_factory=dict)
    plan_preview: dict | None = None
