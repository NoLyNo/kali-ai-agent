"""Derive directly connected subnets from real interface facts and authorize them.

Only subnets FULLY inside AUTHORIZED_NETWORKS (environment or database) are
eligible for discovery. Everything else is a proposal - never probed.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from sqlalchemy.orm import Session

from backend.security.policy import PolicyGuard

MAX_AUTO_TARGETS = 256  # bound of one automatic scope (8 GB, safe rate)


def _authorized_networks(guard: PolicyGuard, db: Session | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = list(guard.settings.authorized_cidrs())
    if db is not None:
        networks.extend(guard.authorized_networks_db(db))
    return networks


def derive_scopes(facts: dict[str, Any], db: Session | None = None, guard: PolicyGuard | None = None) -> dict[str, Any]:
    guard = guard or PolicyGuard()
    authorized = _authorized_networks(guard, db)
    authorized_str = [str(net) for net in authorized]

    scopes: list[dict[str, Any]] = []
    for interface in facts.get("interfaces", []):
        if interface.get("is_up") is False:
            continue
        for address in interface.get("ipv4", []):
            prefix = address.get("prefix")
            if prefix is None:
                continue
            try:
                subnet = ipaddress.ip_network(f"{address['address']}/{prefix}", strict=False)
            except ValueError:
                continue
            eligible = any(subnet.subnet_of(net) for net in authorized if net.version == subnet.version and subnet.num_addresses <= net.num_addresses)
            usable = max(0, subnet.num_addresses - 2)
            scopes.append(
                {
                    "cidr": str(subnet),
                    "interface": interface.get("name"),
                    "interface_type": interface.get("type"),
                    "address": address["address"],
                    "eligible": eligible,
                    "runnable": eligible and subnet.num_addresses <= MAX_AUTO_TARGETS,
                    "usable_addresses": usable,
                    "reason": (
                        "inclus dans AUTHORIZED_NETWORKS"
                        if eligible and subnet.num_addresses <= MAX_AUTO_TARGETS
                        else "autorisé mais trop large : précisez un CIDR plus petit (max %d adresses)" % MAX_AUTO_TARGETS
                        if eligible
                        else "non autorisé : ajoutez la plage dans Paramètres → Plages autorisées si vous êtes autorisé à l'auditer"
                    ),
                }
            )

    eligible_scopes = [s for s in scopes if s["eligible"]]
    runnable_scopes = [s for s in scopes if s["runnable"]]
    proposed_scopes = [s for s in scopes if not s["eligible"]]

    return {
        "authorized_networks": authorized_str,
        "default_gateway": facts.get("default_gateway"),
        "routes": facts.get("routes", [])[:50],
        "scopes": sorted(scopes, key=lambda s: (-int(s["eligible"]), s["cidr"])),
        "eligible": [s["cidr"] for s in eligible_scopes],
        "runnable": [s["cidr"] for s in runnable_scopes],
        "proposed": [s["cidr"] for s in proposed_scopes],
        "scopes_total": len(scopes),
        "note": "Les sous-réseaux non autorisés sont proposés uniquement : aucun scan n'est exécuté par cette analyse.",
    }
