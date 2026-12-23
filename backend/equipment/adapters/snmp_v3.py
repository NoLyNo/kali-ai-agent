"""SNMPv3 adapter (read-only standard MIBs, authPriv preferred).

Secrets are never placed on a command line: the `snmp` tool receives a
credential id and builds a temporary net-snmp config file (0600) internally.
"""

from __future__ import annotations

from typing import Any

from backend.equipment.adapters.base import AdapterCapability, BaseDeviceAdapter
from backend.tools.registry import tool_registry


class SNMPv3Adapter(BaseDeviceAdapter):
    protocol = "snmp_v3"
    capabilities = frozenset({AdapterCapability.TEST, AdapterCapability.INFO})

    def _credential_id(self) -> str | None:
        return self.config.get("credential_id")

    def test_connection(self) -> dict[str, Any]:
        tool = next((t for t in tool_registry.status() if t["name"] == "snmp"), None)
        requires_key = tool is not None and tool["binary"] == "snmpget" and not tool["installed"]
        if requires_key:
            return {"status": "unavailable", "reason": "snmpget (net-snmp) n'est pas installé sur cet hôte", "protocol": self.protocol}
        if not self.credential.get("username"):
            return {"status": "failed", "reason": "identifiants SNMPv3 requis (username)", "protocol": self.protocol}
        return {
            "status": "reachable",
            "authenticated": False,
            "reason": "Identifiants SNMPv3 fournis : le test réel interroge les OIDs système via l'outil snmp contrôlé (GET /equipment/{id}/connections/{id}/test).",
            "protocol": self.protocol,
        }
