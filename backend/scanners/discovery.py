"""Network Discovery Engine: policy-checked, tool-driven, real host persistence."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.events import event_bus
from backend.core.logging import get_logger
from backend.database.models import ScanResult
from backend.network.ip_utils import assert_authorized_target
from backend.network.topology import upsert_host
from backend.security.policy import PolicyGuard
from backend.tools.registry import tool_registry

log = get_logger("discovery")

# Passive-first order; active ARP/ICMP tools only used when available and permitted.
DISCOVERY_PRIORITY = ["local_arp_table", "arp-scan", "netdiscover", "nmap_host_discovery", "fping"]


class DiscoveryEngine:
    def __init__(self, guard: PolicyGuard | None = None) -> None:
        self.guard = guard or PolicyGuard()

    def discover(self, db: Session, target: str, tool: str | None = None, actor: str = "system") -> dict[str, Any]:
        ips = assert_authorized_target(target, db=db, guard=self.guard)
        chosen = [tool] if tool else DISCOVERY_PRIORITY
        attempts: list[dict[str, Any]] = []
        hosts_out: list[dict[str, Any]] = []

        for name in chosen:
            status_map = {t["name"]: t for t in tool_registry.status()}
            info = status_map.get(name)
            if not info or not info["available"]:
                attempts.append({"tool": name, "status": "unavailable", "reason": info["reason"] if info else "not registered"})
                continue
            kwargs = self._build_kwargs(name, target, ips)
            result = tool_registry.execute(name, kwargs, actor=actor, db=db)
            attempts.append({"tool": name, "status": result.status, "error": result.error, "duration_ms": result.duration_ms})
            if result.status != "ok":
                continue

            # Store real execution evidence
            db.add(
                ScanResult(
                    tool=name,
                    target=target,
                    status=result.status,
                    raw_summary=(result.stdout or "")[:8000],
                    parsed=result.parsed,
                    command_display=result.command_display,
                )
            )
            db.commit()

            for host_data in result.parsed.get("hosts", []):
                if host_data.get("ip") not in ips:
                    continue  # Never persist out-of-scope hosts
                if self.guard.mode == "observation" and name not in {"local_arp_table", "local_host_inventory"}:
                    continue
                host, is_new = upsert_host(db, host_data, guard=self.guard, actor=actor)
                hosts_out.append({"ip": host.ip, "mac": host.mac, "vendor": host.vendor, "new": is_new})
            if hosts_out:
                break

        payload = {
            "target": target,
            "authorized_ips": len(ips),
            "tool_used": next((a["tool"] for a in attempts if a["status"] == "ok"), None),
            "hosts": hosts_out,
            "attempts": attempts,
        }
        event_bus.emit_sync("discovery.completed", payload)
        log.info("discovery_completed", extra={"event": "discovery", "hosts": len(hosts_out), "tool": payload["tool_used"]})
        return payload

    @staticmethod
    def _build_kwargs(name: str, target: str, ips: list[str]) -> dict[str, Any]:
        if name in {"arp-scan", "netdiscover", "nmap_host_discovery", "fping"}:
            return {"target": target}
        if name == "local_arp_table":
            return {}
        return {"target": target}
