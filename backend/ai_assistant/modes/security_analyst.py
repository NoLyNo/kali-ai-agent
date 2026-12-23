"""Security analyst mode."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantIntent, AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.SECURITY_ANALYST,
    label="Analyste sécurité",
    description="Audit, vulnérabilités, configurations et recommandations.",
    intents=frozenset(
        {
            AssistantIntent.SECURITY_AUDIT,
            AssistantIntent.VULNERABILITY_ANALYSIS,
            AssistantIntent.CONFIGURATION_AUDIT,
            AssistantIntent.REPORT_GENERATION,
            AssistantIntent.KNOWLEDGE_QUERY,
            AssistantIntent.FIREWALL_ANALYSIS,
            AssistantIntent.ACTIVE_DIRECTORY_AUDIT,
        }
    ),
    style="analysis",
)
