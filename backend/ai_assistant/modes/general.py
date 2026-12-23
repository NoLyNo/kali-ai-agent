"""General mode: conversational assistant, all intents."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.GENERAL,
    label="Général",
    description="Assistant conversationnel généraliste réseau et cybersécurité.",
    intents=None,
    style="conversational",
)
