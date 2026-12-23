"""Kali Tool Manager: declarative tool fiches merged with real detection and admin state.

Every fiche reports the REAL status detected on this host (installed, version,
permissions, availability) plus declarative metadata (team, risk, capabilities,
supported modes, output format, dependencies). Nothing is assumed installed.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.database.models import ToolState
from backend.security.audit import record_audit
from backend.tools.registry import tool_registry

# Declarative metadata per tool. Active/offensive tools are Red Team, capture and
# log analysis tools are Blue Team, shared administration tools are Core.
TOOL_METADATA: dict[str, dict[str, Any]] = {
    "nmap": {"team": "red", "risk": "medium", "capabilities": ["network_scan", "service_detection"], "modes": ["audit", "remediation"], "output": "xml"},
    "nmap_host_discovery": {"team": "red", "risk": "low", "capabilities": ["host_discovery"], "modes": ["audit", "remediation"], "output": "xml", "deps": ["nmap"]},
    "nmap-nse": {"team": "red", "risk": "high", "capabilities": ["vulnerability_probe"], "modes": ["audit", "remediation"], "output": "xml", "deps": ["nmap"]},
    "netdiscover": {"team": "red", "risk": "medium", "capabilities": ["host_discovery", "raw_socket"], "modes": ["audit", "remediation"], "output": "text"},
    "arp-scan": {"team": "red", "risk": "medium", "capabilities": ["host_discovery", "raw_socket"], "modes": ["audit", "remediation"], "output": "text"},
    "fping": {"team": "red", "risk": "low", "capabilities": ["host_discovery"], "modes": ["audit", "remediation"], "output": "text"},
    "traceroute": {"team": "red", "risk": "low", "capabilities": ["path_discovery"], "modes": ["audit", "remediation"], "output": "text"},
    "nikto": {"team": "red", "risk": "high", "capabilities": ["web_scan"], "modes": ["audit", "remediation"], "output": "json"},
    "whatweb": {"team": "red", "risk": "medium", "capabilities": ["web_fingerprint"], "modes": ["audit", "remediation"], "output": "json"},
    "testssl.sh": {"team": "red", "risk": "medium", "capabilities": ["tls_audit"], "modes": ["audit", "remediation"], "output": "text"},
    "greenbone": {"team": "red", "risk": "high", "capabilities": ["vulnerability_scan"], "modes": ["audit", "remediation"], "output": "text", "deps": ["gvm-cli"]},
    "tshark": {"team": "blue", "risk": "medium", "capabilities": ["packet_capture", "requires_root"], "modes": ["observation", "audit"], "output": "json-lines"},
    "tcpdump": {"team": "blue", "risk": "medium", "capabilities": ["packet_capture", "requires_root"], "modes": ["observation", "audit"], "output": "text"},
    "suricata": {"team": "blue", "risk": "low", "capabilities": ["ids"], "modes": ["observation", "audit"], "output": "text"},
    "zeek": {"team": "blue", "risk": "low", "capabilities": ["network_security_monitor"], "modes": ["observation", "audit"], "output": "text"},
    "lynis": {"team": "blue", "risk": "low", "capabilities": ["host_hardening"], "modes": ["observation", "audit"], "output": "text"},
    "psutil": {"team": "blue", "risk": "low", "capabilities": ["host_metrics"], "modes": ["observation", "audit", "remediation"], "output": "json"},
    "snmp": {"team": "blue", "risk": "low", "capabilities": ["device_inventory"], "modes": ["observation", "audit"], "output": "text"},
    "mtr": {"team": "core", "risk": "low", "capabilities": ["path_diagnostics"], "modes": ["audit"], "output": "text"},
    "iperf3": {"team": "core", "risk": "low", "capabilities": ["bandwidth_test"], "modes": ["audit"], "output": "json"},
    "scapy": {"team": "core", "risk": "high", "capabilities": ["raw_socket", "requires_root"], "modes": ["audit"], "output": "text"},
    "local_network_facts": {"team": "core", "risk": "low", "capabilities": ["network_facts", "interface_inventory"], "modes": ["observation", "audit", "remediation"], "output": "json"},
    "local_host_inventory": {"team": "core", "risk": "low", "capabilities": ["host_inventory"], "modes": ["observation", "audit", "remediation"], "output": "json"},
    "local_arp_table": {"team": "core", "risk": "low", "capabilities": ["arp_inventory"], "modes": ["observation", "audit", "remediation"], "output": "json"},
    "local_tcp_probe": {"team": "core", "risk": "low", "capabilities": ["port_probe"], "modes": ["audit", "remediation"], "output": "json"},
    "local_icmp_latency": {"team": "core", "risk": "low", "capabilities": ["latency_measure"], "modes": ["audit", "remediation"], "output": "json"},
    "ssh_config_read": {"team": "core", "risk": "medium", "capabilities": ["config_read", "ssh"], "modes": ["audit", "remediation"], "output": "text", "deps": ["ssh"]},
    "local_config_read": {"team": "core", "risk": "low", "capabilities": ["config_import"], "modes": ["observation", "audit"], "output": "text"},
}

DEFAULT_METADATA: dict[str, Any] = {
    "team": "core",
    "risk": "low",
    "capabilities": [],
    "modes": ["observation", "audit", "remediation"],
    "output": "text",
    "deps": [],
}


class ToolManager:
    def _states(self, db: Session) -> dict[str, ToolState]:
        return {row.tool: row for row in db.query(ToolState).all()}

    def is_enabled(self, name: str, db: Session | None = None) -> bool:
        owns = db is None
        if owns:
            from backend.database.base import get_session_factory

            db = get_session_factory()()
        try:
            row = db.query(ToolState).filter(ToolState.tool == name).first()
            return True if row is None else bool(row.enabled)
        finally:
            if owns:
                db.close()

    def set_enabled(self, name: str, enabled: bool, actor: str, db: Session) -> dict[str, Any]:
        tool_registry.get(name)  # raises ToolUnavailable if not whitelisted
        row = db.query(ToolState).filter(ToolState.tool == name).first()
        if row is None:
            row = ToolState(tool=name, enabled=enabled, updated_by=actor)
            db.add(row)
        else:
            row.enabled = enabled
            row.updated_by = actor
        db.commit()
        record_audit(db, actor, "tool.state_change", name, details={"enabled": enabled})
        return {"tool": name, "enabled": enabled, "updated_by": actor}

    def fiche(self, detected: dict[str, Any], state: ToolState | None) -> dict[str, Any]:
        meta = {**DEFAULT_METADATA, **TOOL_METADATA.get(detected["name"], {})}
        return {
            "tool_id": detected["name"],
            "name": detected["name"],
            "executable": detected["binary"],
            "category": detected["category"],
            "team": meta["team"],
            "risk_level": meta["risk"],
            "capabilities": meta["capabilities"],
            "supported_modes": meta["modes"],
            "output_format": meta["output"],
            "dependencies": [
                {"tool": dep, "available": next((t["available"] for t in tool_registry.status() if t["name"] == dep or t["binary"] == dep), False)}
                for dep in meta.get("deps", [])
            ],
            "requires_root": detected["requires_root"],
            "installed": detected["installed"],
            "version": detected["version"],
            "permissions_ok": detected["permissions_ok"],
            "available": detected["available"],
            "reason": detected["reason"],
            "enabled": True if state is None else bool(state.enabled),
            "timeout_seconds": get_settings().tool_timeout_seconds,
            "description": detected.get("description", ""),
        }

    def catalog(self, db: Session) -> dict[str, Any]:
        states = self._states(db)
        fiches = [self.fiche(t, states.get(t["name"])) for t in tool_registry.status()]
        teams = sorted({f["team"] for f in fiches})
        return {
            "tools": fiches,
            "counts": {
                "total": len(fiches),
                "available": sum(1 for f in fiches if f["available"]),
                "enabled": sum(1 for f in fiches if f["enabled"]),
                "by_team": {team: sum(1 for f in fiches if f["team"] == team) for team in teams},
            },
            "note": "Statut détecté sur l'hôte réel à chaque démarrage ; jamais supposé installé.",
        }


tool_manager = ToolManager()
