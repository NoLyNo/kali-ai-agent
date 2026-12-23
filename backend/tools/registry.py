"""Central registry of all controlled tools (whitelist)."""

from __future__ import annotations

import sys
from typing import Any

from backend.backups.collector import local_config_read, ssh_config_read
from backend.core.errors import ToolUnavailable
from backend.tools.base import ArgRule, ToolResult, ToolSpec
from backend.tools.builtin import local_arp_table, local_host_inventory, local_icmp_latency, local_network_facts, local_tcp_probe
from backend.tools.executor import executor
from backend.tools.validators import choice, positive_int, safe_text, target_ip

from backend.tools.audit import greenbone, lynis, nikto, nmap_nse, testssl, whatweb
from backend.tools.diagnostic import iperf3, mtr, scapy, tcpdump, tshark
from backend.tools.discovery import arp_scan, fping, netdiscover, nmap, traceroute
from backend.tools.monitoring import psutil_tool, snmp, suricata, zeek


def _bool_arg(value: Any) -> list[str]:
    if value is not True and value is not False and value is not None:
        raise ValueError("banner must be a boolean")
    return []


LOCAL_SPECS: list[ToolSpec] = [
    ToolSpec(
        name="local_host_inventory",
        binary=sys.executable,
        category="passive",
        passive=True,
        description="Real local host inventory via psutil",
        version_args=("-c", "import psutil;print(psutil.__version__)"),
        builtin=local_host_inventory,
    ),
    ToolSpec(
        name="local_network_facts",
        binary=sys.executable,
        category="passive",
        passive=True,
        description="Local interfaces (IPv4/IPv6 prefixes), default gateway and routing table (read-only)",
        version_args=("-c", "import socket;print('builtin')"),
        builtin=local_network_facts,
    ),
    ToolSpec(
        name="local_arp_table",
        binary=sys.executable,
        category="passive",
        passive=True,
        description="Read real OS ARP neighbor cache",
        version_args=("-c", "import psutil;print(psutil.__version__)"),
        builtin=local_arp_table,
    ),
    ToolSpec(
        name="local_tcp_probe",
        binary=sys.executable,
        category="active",
        passive=False,
        description="Authorized single-port TCP connect probe with optional banner",
        version_args=("-c", "import socket;print('builtin')"),
        builtin=local_tcp_probe,
        args={
            "target": ArgRule(target_ip, required=True, is_target=True),
            "port": ArgRule(positive_int(65535), required=True),
            "timeout_ms": ArgRule(positive_int(5000), default=1000),
            "banner": ArgRule(_bool_arg, default=False),
        },
    ),
    ToolSpec(
        name="local_icmp_latency",
        binary=sys.executable,
        category="active",
        passive=False,
        description="Real ICMP latency measurement via system ping",
        version_args=("-c", "import socket;print('builtin')"),
        builtin=local_icmp_latency,
        args={
            "target": ArgRule(target_ip, required=True, is_target=True),
            "count": ArgRule(positive_int(10), default=1),
            "timeout_ms": ArgRule(positive_int(5000), default=1000),
        },
    ),
    ToolSpec(
        name="ssh_config_read",
        binary="ssh",
        category="config_read",
        passive=True,
        description="Read-only vendor configuration over key-based SSH",
        version_args=("-V",),
        builtin=ssh_config_read,
        args={
            "target": ArgRule(target_ip, required=True, is_target=True),
            "username": ArgRule(safe_text(64), required=True),
            "vendor": ArgRule(choice(tuple(["auto", "cisco_ios", "cisco_asa", "juniper_junos", "mikrotik_routeros", "fortinet_fortios", "hp_procurve", "linux_openssh", "generic"])), required=True),
            "config_type": ArgRule(choice(("running-config", "startup-config")), default="running-config"),
            "port": ArgRule(positive_int(65535), default=22),
        },
    ),
    ToolSpec(
        name="local_config_read",
        binary=sys.executable,
        category="passive",
        passive=True,
        description="Import a real local configuration file from backups/seeds/",
        version_args=("-c", "import os;print('builtin')"),
        builtin=local_config_read,
        args={"filename": ArgRule(safe_text(120), required=True)},
    ),
]


class ToolRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._detected: dict[str, dict[str, Any]] = {}

    def register(self, *specs: ToolSpec) -> None:
        for spec in specs:
            self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        if name not in self._specs:
            raise ToolUnavailable(
                f"Tool '{name}' is not in the whitelist",
                {"tool": name, "available": sorted(self._specs)},
            )
        return self._specs[name]

    def names(self) -> list[str]:
        return sorted(self._specs)

    def detect_all(self) -> dict[str, dict[str, Any]]:
        self._detected = {}
        for name, spec in self._specs.items():
            available, version, reason = spec.detect_version()
            perm_ok, perm_reason = spec.check_permissions()
            self._detected[name] = {
                "name": name,
                "binary": spec.binary if spec.builtin is None else "builtin",
                "category": spec.category,
                "passive": spec.passive,
                "requires_root": spec.requires_root,
                "installed": available,
                "version": version,
                "permissions_ok": perm_ok,
                "available": available and perm_ok,
                "reason": reason or perm_reason or "",
                "description": spec.description,
            }
        return self._detected

    def status(self) -> list[dict[str, Any]]:
        if not self._detected:
            self.detect_all()
        return list(self._detected.values())

    def execute(self, name: str, kwargs: dict[str, Any], actor: str = "system", db=None) -> ToolResult:
        return executor.execute(self.get(name), kwargs, actor=actor, db=db)


tool_registry = ToolRegistry()
tool_registry.register(
    nmap.SPEC,
    nmap.HOST_DISCOVERY_SPEC,
    netdiscover.SPEC,
    arp_scan.SPEC,
    fping.SPEC,
    traceroute.SPEC,
    tshark.SPEC,
    tcpdump.SPEC,
    mtr.SPEC,
    iperf3.SPEC,
    scapy.SPEC,
    nmap_nse.SPEC,
    greenbone.SPEC,
    nikto.SPEC,
    lynis.SPEC,
    testssl.SPEC,
    whatweb.SPEC,
    zeek.SPEC,
    suricata.SPEC,
    snmp.SPEC,
    psutil_tool.SPEC,
    *LOCAL_SPECS,
)
