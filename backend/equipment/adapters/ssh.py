"""SSH adapter: wraps the existing controlled SSH configuration collection.

Authentication is key-based only (BACKUP_SSH_KEY on the server); the adapter
never guesses a username or a password.
"""

from __future__ import annotations

import os
from typing import Any

from backend.equipment.adapters.base import AdapterCapability, BaseDeviceAdapter
from backend.tools.registry import tool_registry


class SSHAdapter(BaseDeviceAdapter):
    protocol = "ssh"
    capabilities = frozenset({AdapterCapability.TEST, AdapterCapability.CONFIG})

    def test_connection(self) -> dict[str, Any]:
        tool = next((t for t in tool_registry.status() if t["name"] == "ssh_config_read"), None)
        if tool is None or not tool["available"]:
            return {"status": "unavailable", "reason": (tool or {}).get("reason", "client SSH absent"), "protocol": self.protocol}
        key = os.environ.get("BACKUP_SSH_KEY", "")
        if not key or not os.path.isfile(key):
            return {"status": "unavailable", "reason": "BACKUP_SSH_KEY non configurée (authentification par clé obligatoire)", "protocol": self.protocol}
        if not self.config.get("username") and not self.credential.get("username"):
            return {"status": "failed", "reason": "utilisateur SSH explicite requis (jamais deviné)", "protocol": self.protocol}
        return {
            "status": "reachable",
            "authenticated": False,
            "reason": "Client SSH disponible et clé configurée : l'authentification réelle a lieu lors de la collecte de configuration.",
            "protocol": self.protocol,
        }

    def collect_configuration(self) -> dict[str, Any]:
        # Real collection is performed by the BackupService through the controlled
        # executor (host_id + approved path); the adapter does not run commands itself.
        return {
            "status": "delegated",
            "reason": "La collecte SSH réelle passe par /equipment/onboard ou /backups (BackupService, exécuteur contrôlé).",
            "protocol": self.protocol,
        }
