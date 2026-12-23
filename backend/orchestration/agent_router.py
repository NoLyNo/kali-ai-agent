"""Capability-based agent routing over the declarative catalog.

The catalog is built from static declarations (no agent import), so routing
never loads an agent into memory: only the selected agent is loaded lazily by
the orchestrator when a task is dispatched.
"""

from __future__ import annotations

from typing import Any

from backend.agents.orchestrator import AUTHORIZED_AGENT_ACTIONS
from backend.contracts.agents import ACTION_RISK, AGENT_DOMAINS

DOMAIN_ORDER = ("red", "blue", "purple", "netadmin", "core")


def agent_catalog() -> list[dict[str, Any]]:
    return [
        {
            "agent_id": name,
            "domain": AGENT_DOMAINS.get(name, "core"),
            "actions": [{"name": action, "risk": ACTION_RISK.get(action, "low")} for action in actions],
        }
        for name, actions in sorted(AUTHORIZED_AGENT_ACTIONS.items())
    ]


def route(action: str, domain: str | None = None) -> list[dict[str, Any]]:
    """Return every agent able to perform `action`, optionally filtered by domain.

    Sorted by domain priority then increasing risk so the least risky eligible
    agent comes first. An empty list means no agent provides the action.
    """
    if domain is not None and domain not in DOMAIN_ORDER:
        return []
    matches: list[dict[str, Any]] = []
    for name, actions in AUTHORIZED_AGENT_ACTIONS.items():
        if action not in actions:
            continue
        agent_domain = AGENT_DOMAINS.get(name, "core")
        if domain is not None and agent_domain != domain:
            continue
        matches.append({"agent_id": name, "action": action, "domain": agent_domain, "risk": ACTION_RISK.get(action, "low")})
    risk_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return sorted(matches, key=lambda m: (DOMAIN_ORDER.index(m["domain"]), risk_order.get(m["risk"], 9), m["agent_id"]))
