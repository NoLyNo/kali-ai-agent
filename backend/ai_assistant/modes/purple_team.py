"""Purple team mode: detection validation and gap analysis."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.PURPLE_TEAM,
    label="Purple Team",
    description="Validation des mécanismes de détection et analyse des lacunes.",
    intents=frozenset(
        {
            AssistantIntent.INCIDENT_ANALYSIS,
            AssistantIntent.THREAT_HUNTING,
            AssistantIntent.VULNERABILITY_ANALYSIS,
            AssistantIntent.REPORT_GENERATION,
            AssistantIntent.KNOWLEDGE_QUERY,
        }
    ),
    style="report",
)
