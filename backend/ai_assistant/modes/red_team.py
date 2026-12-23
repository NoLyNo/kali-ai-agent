"""Red team mode: authorized offensive evaluation (lab or explicit scope)."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.RED_TEAM,
    label="Red Team",
    description="Évaluation contrôlée d'infrastructures autorisées.",
    intents=frozenset(
        {
            AssistantIntent.NETWORK_DISCOVERY,
            AssistantIntent.NETWORK_ANALYSIS,
            AssistantIntent.VULNERABILITY_ANALYSIS,
            AssistantIntent.ACTIVE_DIRECTORY_AUDIT,
            AssistantIntent.FIREWALL_ANALYSIS,
            AssistantIntent.KNOWLEDGE_QUERY,
        }
    ),
    style="analysis",
)
