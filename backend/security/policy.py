"""Central security policy guard: authorization, mode, passive-by-default."""

from __future__ import annotations

import ipaddress
from typing import Any

import yaml

from backend.core.config import CONFIG_DIR, get_settings
from backend.core.errors import PolicyDenied
from backend.core.logging import get_logger

log = get_logger("policy")

MODE_LEVEL = {"observation": 0, "audit": 1, "remediation": 2}


class PolicyGuard:
    def __init__(self) -> None:
        self.settings = get_settings()
        policy_file = CONFIG_DIR / "policy.yaml"
        self.policy: dict[str, Any] = yaml.safe_load(policy_file.read_text(encoding="utf-8")) if policy_file.exists() else {}

    @property
    def mode(self) -> str:
        return self.settings.operation_mode

    def authorized_networks_db(self, db) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        from backend.database.models import AuthorizedNetwork

        rows = db.query(AuthorizedNetwork).filter(AuthorizedNetwork.active.is_(True)).all()
        return [ipaddress.ip_network(row.cidr, strict=False) for row in rows]

    def is_authorized(self, ip: str, db=None) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr in net for net in self.settings.authorized_cidrs()):
            return True
        if db is not None and any(addr in net for net in self.authorized_networks_db(db)):
            return True
        return False

    def assert_target_authorized(self, target: str, db=None) -> None:
        """Accepts an IP, CIDR, comma-separated IPs, or 'host:port'."""
        candidates = [p.strip().split(":")[0] for p in target.split(",") if p.strip()]
        if not candidates:
            raise PolicyDenied("Empty target", {"target": target})
        for candidate in candidates:
            try:
                net = ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                raise PolicyDenied("Invalid target IP/CIDR", {"target": candidate})
            if db is not None:
                allowed = self.is_authorized(candidate, db) or any(
                    net.subnet_of(a) or net.overlaps(a) or a.overlaps(net) for a in self.authorized_networks_db(db)
                )
            else:
                allowed = any(net.subnet_of(a) or net.overlaps(a) or a.overlaps(net) for a in self.settings.authorized_cidrs())
            if not allowed:
                raise PolicyDenied(
                    "Target is outside authorized networks",
                    {"target": candidate, "authorized": [str(n) for n in self.settings.authorized_cidrs()]},
                )

    def assert_tool_allowed(self, category: str, tool_name: str) -> None:
        if category == "config_write" and self.mode != "remediation":
            raise PolicyDenied("Configuration changes require remediation mode", {"mode": self.mode})
        if category == "active" and (self.settings.passive_only or self.mode == "observation"):
            raise PolicyDenied(
                "Active scanning disabled in observation/passive mode",
                {"mode": self.mode, "passive_only": self.settings.passive_only, "tool": tool_name},
            )
        allowed_categories = (self.policy.get("allowed_tool_categories") or {}).get(self.mode, ["passive", "local"])
        if category not in allowed_categories:
            raise PolicyDenied(
                "Tool category not permitted in current mode",
                {"mode": self.mode, "category": category, "tool": tool_name},
            )

    def assert_action_allowed(self, action: str) -> None:
        if action in {"restore_config", "remediate"} and not (self.policy.get("require_approval_for_restore", True)):
            raise PolicyDenied("Approval policy misconfigured", {"action": action})
        if self.mode == "observation" and action not in {"discover_passive", "get_status", "get_topology", "get_hosts"}:
            raise PolicyDenied("Action not permitted in observation mode", {"mode": self.mode, "action": action})

    def status(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "passive_only": self.settings.passive_only,
            "authorized_networks": [str(n) for n in self.settings.authorized_cidrs()],
            "policy": self.policy,
        }


policy_guard = PolicyGuard()
