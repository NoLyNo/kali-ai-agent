"""Network administration mode."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.NETWORK_ADMIN,
    label="Administration réseau",
    description="Inventaire, surveillance, configuration et architecture réseau.",
    intents=frozenset(
        {
            AssistantIntent.NETWORK_DISCOVERY,
            AssistantIntent.NETWORK_ANALYSIS,
            AssistantIntent.NETWORK_MONITORING,
            AssistantIntent.CONFIGURATION_AUDIT,
            AssistantIntent.CONFIGURATION_GENERATION,
            AssistantIntent.FIREWALL_ANALYSIS,
            AssistantIntent.KNOWLEDGE_QUERY,
        }
    ),
    max_knowledge_extracts=5,
    style="analysis",
)
