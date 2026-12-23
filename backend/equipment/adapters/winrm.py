"""WinRM adapter: requires the optional pywinrm dependency.

Declared unavailable when pywinrm is missing - never simulated. WMI is not
supported on this Linux-hosted deployment (no native WMI client), which is also
declared explicitly.
"""

from __future__ import annotations

from typing import Any

from backend.equipment.adapters.base import AdapterCapability, BaseDeviceAdapter


class WinRMAdapter(BaseDeviceAdapter):
    protocol = "winrm"
    capabilities = frozenset({AdapterCapability.TEST})

    def test_connection(self) -> dict[str, Any]:
        try:
            import winrm  # type: ignore
        except ImportError:
            return {
                "status": "unavailable",
                "reason": "pywinrm n'est pas installé : pip install pywinrm (aucune simulation). WMI non supporté sur cet hôte.",
                "protocol": self.protocol,
            }

        username = self.credential.get("username") or self.config.get("username")
        password = self.credential.get("password")
        if not username or not password:
            return {"status": "failed", "reason": "compte WinRM explicite requis (jamais deviné)", "protocol": self.protocol}
        port = int(self.config.get("port") or 5986)
        endpoint = f"https://{self.target}:{port}/wsman"
        try:
            session = winrm.Session(endpoint, auth=(username, password), transport="ntlm", server_cert_validation="validate")
            result = session.run_ps("(Get-ComputerInfo | Select-Object CsName, WindowsVersion | ConvertTo-Json)")
        except Exception as exc:  # noqa: BLE001 - library-specific errors
            return {"status": "failed", "reason": f"{type(exc).__name__}: {str(exc)[:200]}", "protocol": self.protocol}
        authenticated = result.status_code == 0
        return {
            "status": "reachable",
            "authenticated": authenticated,
            "reason": "WinRM authentifié (TLS vérifié)" if authenticated else f"WinRM refusé (code {result.status_code})",
            "protocol": self.protocol,
        }
