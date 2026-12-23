"""Four specialized coordinators (Red, Blue, Purple, Network Administration)."""

from backend.orchestration.coordinators.base import (
    Coordinator,
    coordinator_catalog,
    coordinator_for_agent,
    coordinators_for_plan,
    get_coordinator,
)

__all__ = [
    "Coordinator",
    "coordinator_catalog",
    "coordinator_for_agent",
    "coordinators_for_plan",
    "get_coordinator",
]
