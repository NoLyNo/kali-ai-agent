"""Discovery Phase 5: encrypted credentials, connection profiles and honest tests."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.network.topology import upsert_host
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _loopback_host() -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        return host.id
    finally:
        db.close()


def test_credential_is_encrypted_and_never_returned(client, auth_headers):
    from backend.database.models import CredentialStore
    from backend.equipment.credentials import resolve_credential

    res = client.post(
        "/api/v1/equipment/credentials",
        json={"name": "snmp-lab", "kind": "snmp_v3", "payload": {"username": "monitor", "auth_password": "AuthSecret123", "priv_password": "PrivSecret123"}},
        headers=auth_headers,
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert "payload" not in body
    assert "AuthSecret123" not in res.text

    listed = client.get("/api/v1/equipment/credentials", headers=auth_headers).json()
    assert any(c["name"] == "snmp-lab" for c in listed)
    assert "AuthSecret123" not in str(listed)

    db = get_session_factory()()
    try:
        row = db.query(CredentialStore).filter(CredentialStore.name == "snmp-lab").first()
        assert row is not None and row.encrypted_payload
        assert "AuthSecret123" not in row.encrypted_payload
        assert resolve_credential(db, row.id)["auth_password"] == "AuthSecret123"
    finally:
        db.close()


def test_secrets_are_refused_in_connection_config(client, auth_headers):
    host_id = _loopback_host()
    res = client.post(f"/api/v1/equipment/{host_id}/connections", json={"protocol": "ssh", "config": {"password": "x"}}, headers=auth_headers)
    assert res.status_code == 422, res.text
    unknown = client.post(f"/api/v1/equipment/{host_id}/connections", json={"protocol": "ssh", "config": {"weird": 1}}, headers=auth_headers)
    assert unknown.status_code == 422


def test_credential_kind_must_match_protocol(client, auth_headers):
    host_id = _loopback_host()
    credential = client.post(
        "/api/v1/equipment/credentials",
        json={"name": "snmp-only", "kind": "snmp_v3", "payload": {"username": "u", "auth_password": "AuthSecret123"}},
        headers=auth_headers,
    ).json()
    res = client.post(
        f"/api/v1/equipment/{host_id}/connections",
        json={"protocol": "ssh", "config": {"username": "audit"}, "credential_id": credential["id"]},
        headers=auth_headers,
    )
    assert res.status_code == 422, res.text
    assert "kind" in res.text.lower()


def test_ssh_test_connection_is_honest(client, auth_headers):
    host_id = _loopback_host()
    connection = client.post(f"/api/v1/equipment/{host_id}/connections", json={"protocol": "ssh", "config": {"username": "audit"}}, headers=auth_headers).json()
    tested = client.post(f"/api/v1/equipment/{host_id}/connections/{connection['id']}/test", headers=auth_headers)
    assert tested.status_code == 200, tested.text
    body = tested.json()
    assert body["result"]["status"] in {"unavailable", "failed", "reachable"}
    if body["result"]["status"] != "reachable":
        assert body["result"]["reason"]
    # No real authentication happened in this environment.
    assert body["management_status"] != "authenticated"


def test_authenticated_status_only_after_real_auth(monkeypatch, client, auth_headers):
    from backend.equipment import service as service_module

    host_id = _loopback_host()
    connection = client.post(f"/api/v1/equipment/{host_id}/connections", json={"protocol": "ssh", "config": {"username": "audit"}}, headers=auth_headers).json()

    class FakeAdapter:
        protocol = "ssh"

        def test_connection(self):
            return {"status": "reachable", "authenticated": True, "reason": "authentification simulée (test)"}

    monkeypatch.setattr(service_module, "build_adapter", lambda *args, **kwargs: FakeAdapter())
    tested = client.post(f"/api/v1/equipment/{host_id}/connections/{connection['id']}/test", headers=auth_headers).json()
    assert tested["result"]["authenticated"] is True
    assert tested["management_status"] == "authenticated"


def test_connections_list_and_delete(client, auth_headers):
    host_id = _loopback_host()
    connection = client.post(f"/api/v1/equipment/{host_id}/connections", json={"protocol": "snmp_v3", "config": {"port": 161}}, headers=auth_headers).json()
    listed = client.get(f"/api/v1/equipment/{host_id}/connections", headers=auth_headers).json()
    assert any(c["id"] == connection["id"] for c in listed)
    deleted = client.delete(f"/api/v1/equipment/{host_id}/connections/{connection['id']}", headers=auth_headers)
    assert deleted.status_code == 204
    assert all(c["id"] != connection["id"] for c in client.get(f"/api/v1/equipment/{host_id}/connections", headers=auth_headers).json())


def test_https_rest_adapter_is_read_only_and_verified(monkeypatch):
    from backend.equipment.adapters import https_rest

    captured: dict = {}

    class FakeResponse:
        status_code = 200
        headers = {"content-type": "application/json"}

        def json(self):
            return {"hostname": "sw1", "secret_field": "value"}

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, path):
            captured.setdefault("paths", []).append(path)
            return FakeResponse()

    def fake_client(adapter):
        captured["verify"] = adapter._verify()
        captured["headers"] = adapter._headers()
        return FakeClient()

    monkeypatch.setattr(https_rest.HttpsRestAdapter, "_client", fake_client)
    adapter = https_rest.HttpsRestAdapter(target="127.0.0.1", config={"base_url": "https://127.0.0.1"}, credential={"token": "tok-123"})
    result = adapter.test_connection()
    assert result["status"] == "reachable"
    assert result["authenticated"] is True
    assert captured["verify"] is True  # TLS verification by default
    assert captured["headers"]["Authorization"] == "Bearer tok-123"

    info = adapter.get_device_info()
    assert info["status"] == "ok"
    assert "hostname" in info["json_keys"]
    assert "value" not in str(info["json_keys"])  # only keys are exposed, never values

    # Read-only by construction: no write helpers exist on the adapter.
    assert not hasattr(adapter, "post") and not hasattr(adapter, "put") and not hasattr(adapter, "delete")


def test_https_rest_adapter_reports_failures(monkeypatch):
    import httpx

    from backend.equipment.adapters import https_rest

    class FailingClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, path):
            raise httpx.ConnectError("certificat TLS invalide (test)")

    monkeypatch.setattr(https_rest.HttpsRestAdapter, "_client", lambda adapter: FailingClient())
    adapter = https_rest.HttpsRestAdapter(target="127.0.0.1", config={"base_url": "https://127.0.0.1"})
    result = adapter.test_connection()
    assert result["status"] == "failed"
    assert "ConnectError" in result["reason"] or "TLS" in result["reason"]


def test_base_url_must_be_in_scope(client, auth_headers):
    host_id = _loopback_host()
    res = client.post(
        f"/api/v1/equipment/{host_id}/connections",
        json={"protocol": "https_rest", "config": {"base_url": "https://203.0.113.9"}},
        headers=auth_headers,
    )
    assert res.status_code == 403, res.text


def test_winrm_adapter_declares_missing_dependency():
    from backend.equipment.adapters.winrm import WinRMAdapter

    result = WinRMAdapter(target="127.0.0.1", config={}, credential={}).test_connection()
    assert result["status"] == "unavailable"
    assert "pywinrm" in result["reason"]
    assert "WMI" in result["reason"]


def test_credentials_require_privileges(client):
    create_user("viewer_cred", "viewer")
    headers = _auth(client, "viewer_cred", "ViewerPassword123!")
    denied = client.post(
        "/api/v1/equipment/credentials",
        json={"name": "viewer-cred", "kind": "ssh_key", "payload": {"private_key_path": "/tmp/x"}},
        headers=headers,
    )
    assert denied.status_code == 403
    assert client.get("/api/v1/equipment/credentials", headers=headers).status_code == 200
