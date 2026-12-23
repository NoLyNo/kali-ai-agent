"""Permission guard: modes scope the assistant, they never grant permissions.

The mode profiles (backend/ai_assistant/modes) are the single source of truth
for intent scoping; they carry no permission at all.
"""

from __future__ import annotations

from backend.contracts.assistant import AssistantIntent, AssistantMode
from backend.core.errors import Forbidden
from backend.database.models import User
from backend.security.rbac import has_permission


def intents_for_mode(mode: AssistantMode | str) -> set[AssistantIntent] | None:
    from backend.ai_assistant.modes import get_profile

    profile = get_profile(mode)
    return set(profile.intents) if profile.intents is not None else None


def mode_scope(mode: AssistantMode | str) -> dict:
    from backend.ai_assistant.modes import get_profile

    scope = get_profile(mode).to_dict()
    scope["note"] = "Un mode restreint le contexte et les intentions ; il n'ajoute jamais de permission."
    return scope


def assert_permission(user: User, permission: str) -> None:
    if not has_permission(user, permission):
        raise Forbidden(f"Permission '{permission}' requise", {"role": user.role})
