"""Red Team Coordinator: authorized offensive evaluation."""

from backend.orchestration.coordinators.base import Coordinator


class RedTeamCoordinator(Coordinator):
    def __init__(self) -> None:
        super().__init__(
            domain="red",
            name="Red Team Coordinator",
            description="Évaluation offensive autorisée : reconnaissance, exposition, analyse de vulnérabilités, AD. Toute action intrusive exige une approbation.",
            covered_domains=("red",),
        )
