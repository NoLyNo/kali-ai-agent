"""The 8 assistant modes (context/intent scoping only - never permissions)."""

from backend.ai_assistant.modes.base import ModeProfile
from backend.contracts.assistant import AssistantMode


def _profiles() -> dict[AssistantMode, ModeProfile]:
    from backend.ai_assistant.modes import blue_team, expert, general, network_admin, purple_team, red_team, security_analyst, soc_analyst

    modules = (general, network_admin, security_analyst, soc_analyst, red_team, blue_team, purple_team, expert)
    return {module.PROFILE.mode: module.PROFILE for module in modules}


def get_profile(mode: AssistantMode | str) -> ModeProfile:
    return _profiles()[AssistantMode(mode)]


def all_profiles() -> list[dict]:
    return [profile.to_dict() for profile in _profiles().values()]


__all__ = ["ModeProfile", "get_profile", "all_profiles"]
