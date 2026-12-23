"""Expert mode: deepest context, all intents, more evidence."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantMode

PROFILE = ModeProfile(
    mode=AssistantMode.EXPERT,
    label="Expert",
    description="Analyse technique approfondie avec preuves, hypothèses et recommandations.",
    intents=None,
    max_knowledge_extracts=8,
    max_knowledge_chars=5000,
    style="analysis",
    system_hint="Distingue explicitement faits, hypothèses et recommandations.",
)
