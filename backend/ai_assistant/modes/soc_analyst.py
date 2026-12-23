"""SOC analyst mode: incidents, response, hunting."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.SOC_ANALYST,
    label="Analyste SOC",
    description="Analyse des alertes, incidents, réponse et chasse aux menaces.",
    intents=frozenset(
        {
            AssistantIntent.INCIDENT_ANALYSIS,
            AssistantIntent.INCIDENT_RESPONSE,
            AssistantIntent.THREAT_HUNTING,
            AssistantIntent.KNOWLEDGE_QUERY,
            AssistantIntent.REPORT_GENERATION,
        }
    ),
    max_knowledge_extracts=4,
    style="diagnostic",
)
