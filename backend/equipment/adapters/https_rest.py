"""HTTPS/REST adapter: read-only vendor API access with TLS verification.

Only GET operations are implemented. TLS certificates are verified unless the
administrator explicitly disabled it (recorded in the result, never silent).
The target host is validated by the service against AUTHORIZED_NETWORKS before
any request.
"""

from __future__ import annotations

from typing import Any

import httpx

from backend.equipment.adapters.base import AdapterCapability, BaseDeviceAdapter


class HttpsRestAdapter(BaseDeviceAdapter):
    protocol = "https_rest"
    capabilities = frozenset({AdapterCapability.TEST, AdapterCapability.INFO})

    def _verify(self) -> bool:
        return bool(self.config.get("verify_tls", True))

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        token = self.credential.get("token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _client(self) -> httpx.Client:
        base_url = str(self.config.get("base_url") or "").rstrip("/")
        if not base_url.startswith(("https://", "http://")):
            raise ValueError("base_url must start with https:// (or http:// explicitly)")
        return httpx.Client(base_url=base_url, verify=self._verify(), timeout=6.0, headers=self._headers(), follow_redirects=False)

    def test_connection(self) -> dict[str, Any]:
        try:
            with self._client() as client:
                response = client.get("/")
        except (httpx.HTTPError, ValueError) as exc:
            return {
                "status": "failed",
                "reason": f"Connexion impossible ({type(exc).__name__}) : {str(exc)[:200]}",
                "protocol": self.protocol,
                "tls_verified": self._verify(),
            }
        authenticated = response.status_code not in (401, 403)
        return {
            "status": "reachable",
            "authenticated": authenticated and bool(self.credential.get("token")),
            "http_status": response.status_code,
            "tls_verified": self._verify(),
            "reason": (
                f"API joignable (HTTP {response.status_code})"
                + ("" if authenticated else " - authentification refusée (401/403)")
                + ("" if self._verify() else " - ATTENTION : vérification TLS désactivée explicitement")
            ),
            "protocol": self.protocol,
        }

    def get_device_info(self) -> dict[str, Any]:
        path = str(self.config.get("info_path") or "/")
        try:
            with self._client() as client:
                response = client.get(path)
        except (httpx.HTTPError, ValueError) as exc:
            return {"status": "error", "reason": f"{type(exc).__name__}: {str(exc)[:200]}", "protocol": self.protocol}
        keys: list[str] = []
        try:
            payload = response.json()
            if isinstance(payload, dict):
                keys = sorted(payload.keys())[:30]
        except ValueError:
            keys = []
        return {
            "status": "ok" if response.status_code < 400 else "error",
            "http_status": response.status_code,
            # Only structure is returned: values may contain secrets.
            "json_keys": keys,
            "content_type": response.headers.get("content-type", "")[:80],
            "protocol": self.protocol,
        }
