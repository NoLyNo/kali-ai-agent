"""IP/CIDR helpers strictly scoped to authorized infrastructure."""

from __future__ import annotations

import ipaddress

from backend.core.errors import ValidationError, PolicyDenied
from backend.security.policy import PolicyGuard


def expand_target(target: str, limit: int = 256) -> list[str]:
    """Expand a comma-separated list of IPs and/or CIDRs into individual IPs."""
    ips: list[str] = []
    seen: set[str] = set()
    for raw in target.split(","):
        raw = raw.strip()
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValidationError("Invalid IP or CIDR", {"value": raw}) from exc
        if net.num_addresses > limit:
            raise ValidationError("Target too large; narrow the range", {"value": raw, "limit": limit})
        for addr in net:
            ip = str(addr)
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
    return ips


def assert_authorized_target(target: str, db=None, guard: PolicyGuard | None = None) -> list[str]:
    ips = expand_target(target)
    guard = guard or PolicyGuard()
    for ip in ips:
        if not guard.is_authorized(ip, db=db):
            raise PolicyDenied("Target outside authorized networks", {"ip": ip})
    return ips
