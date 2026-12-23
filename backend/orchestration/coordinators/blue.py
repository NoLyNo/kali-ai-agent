"""Blue Team Coordinator: detection, defence and incident response."""

from backend.orchestration.coordinators.base import Coordinator


class BlueTeamCoordinator(Coordinator):
    def __init__(self) -> None:
        super().__init__(
            domain="blue",
            name="Blue Team Coordinator",
            description="Défense et SOC : supervision, détection déterministe, captures, réponse à incident. La détection fonctionne sans LLM.",
            covered_domains=("blue",),
        )
