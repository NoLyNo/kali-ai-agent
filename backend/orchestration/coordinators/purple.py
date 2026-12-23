"""Purple Team Coordinator: validates that Red Team activity is detected.

Also hosts the 'core' agents (advisor, reporting, knowledge) since they serve
cross-team analysis and reporting.
"""

from backend.orchestration.coordinators.base import Coordinator


class PurpleTeamCoordinator(Coordinator):
    def __init__(self) -> None:
        super().__init__(
            domain="purple",
            name="Purple Team Coordinator",
            description="Validation des défenses : confrontation des hypothèses Red Team aux détections Blue Team, métriques, conformité, rapports.",
            covered_domains=("purple", "core"),
        )
