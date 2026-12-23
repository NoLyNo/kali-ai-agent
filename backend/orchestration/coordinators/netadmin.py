"""Network Administration Coordinator: inventory, configuration and architecture."""

from backend.orchestration.coordinators.base import Coordinator


class NetworkAdministrationCoordinator(Coordinator):
    def __init__(self) -> None:
        super().__init__(
            domain="netadmin",
            name="Network Administration Coordinator",
            description="Administration réseau : découverte, topologie, audit et sauvegarde de configurations, architecture, planification de segmentation.",
            covered_domains=("netadmin",),
        )
