"""Blue team mode: detection, monitoring and defensive response."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.BLUE_TEAM,
    label="Blue Team",
    description="Détection, surveillance et réponse défensive.",
    intents=frozenset(
        {
            AssistantIntent.INCIDENT_ANALYSIS,
            AssistantIntent.INCIDENT_RESPONSE,
            AssistantIntent.THREAT_HUNTING,
            AssistantIntent.NETWORK_MONITORING,
            AssistantIntent.KNOWLEDGE_QUERY,
            AssistantIntent.REPORT_GENERATION,
        }
    ),
    style="diagnostic",
)
