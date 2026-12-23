"""Coordinator base: one specialized layer per security domain.

Coordinators do not execute anything themselves - they own a domain, list the
agents they coordinate and are used by the Central Orchestrator to label and
validate a mission plan (every planned agent must belong to a coordinator).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.contracts.agents import AGENT_DOMAINS

DOMAIN_ORDER = ("red", "blue", "purple", "netadmin")


@dataclass(frozen=True)
class Coordinator:
    domain: str
    name: str
    description: str
    covered_domains: tuple[str, ...] = field(default_factory=tuple)

    def agent_ids(self) -> list[str]:
        covered = self.covered_domains or (self.domain,)
        return sorted(agent for agent, domain in AGENT_DOMAINS.items() if domain in covered)

    def to_dict(self) -> dict[str, Any]:
        from backend.agents.orchestrator import AUTHORIZED_AGENT_ACTIONS

        agents = self.agent_ids()
        return {
            "domain": self.domain,
            "name": self.name,
            "description": self.description,
            "covered_domains": list(self.covered_domains or (self.domain,)),
            "agents": [{"agent_id": a, "actions": list(AUTHORIZED_AGENT_ACTIONS.get(a, ()))} for a in agents],
            "agent_count": len(agents),
        }


def _instances() -> list[Coordinator]:
    from backend.orchestration.coordinators.blue import BlueTeamCoordinator
    from backend.orchestration.coordinators.netadmin import NetworkAdministrationCoordinator
    from backend.orchestration.coordinators.purple import PurpleTeamCoordinator
    from backend.orchestration.coordinators.red import RedTeamCoordinator

    return [RedTeamCoordinator(), BlueTeamCoordinator(), PurpleTeamCoordinator(), NetworkAdministrationCoordinator()]


def get_coordinator(domain: str) -> Coordinator | None:
    return next((c for c in _instances() if c.domain == domain), None)


def coordinator_for_agent(agent_id: str) -> Coordinator | None:
    agent_domain = AGENT_DOMAINS.get(agent_id)
    if agent_domain is None:
        return None
    return next((c for c in _instances() if agent_domain in (c.covered_domains or (c.domain,))), None)


def coordinator_catalog() -> dict[str, Any]:
    instances = _instances()
    covered = [agent for c in instances for agent in c.agent_ids()]
    return {
        "coordinators": [c.to_dict() for c in instances],
        "agents_covered": len(covered),
        "agents_total": len(AGENT_DOMAINS),
        "unassigned_agents": sorted(set(AGENT_DOMAINS) - set(covered)),
        "note": "Chaque agent appartient à exactement un coordinateur ; les agents « core » sont rattachés au Purple Team.",
    }


def coordinators_for_plan(tasks: list[Any]) -> list[Coordinator]:
    """Unique coordinators implied by a plan, in canonical order."""
    found: dict[str, Coordinator] = {}
    for task in tasks:
        coordinator = coordinator_for_agent(getattr(task, "agent_id", ""))
        if coordinator is not None:
            found[coordinator.domain] = coordinator
    return [found[d] for d in DOMAIN_ORDER if d in found]
