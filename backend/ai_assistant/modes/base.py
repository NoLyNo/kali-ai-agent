"""Mode profiles: a mode only RESTRICTS intents and context, never permissions."""

from __future__ import annotations

from dataclasses import dataclass

from backend.contracts.assistant import AssistantIntent, AssistantMode


@dataclass(frozen=True)
class ModeProfile:
    mode: AssistantMode
    label: str
    description: str
    intents: frozenset[AssistantIntent] | None = None  # None = all intents
    max_knowledge_extracts: int = 5
    max_knowledge_chars: int = 3000
    style: str = "conversational"
    system_hint: str = ""

    def allows(self, intent: AssistantIntent) -> bool:
        if intent in {AssistantIntent.UNKNOWN, AssistantIntent.GENERAL_ASSISTANCE}:
            return True  # greetings/clarifications are always possible
        return self.intents is None or intent in self.intents

    def to_dict(self) -> dict:
        return {
            "mode": self.mode.value,
            "label": self.label,
            "description": self.description,
            "allowed_intents": "all" if self.intents is None else sorted(i.value for i in self.intents),
            "max_knowledge_extracts": self.max_knowledge_extracts,
            "grants_permissions": False,
        }
