"""Kali Tool Manager Phase 1: real health checks, history and change detection."""

from __future__ import annotations

from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_health_check_records_real_status(client, auth_headers):
    res = client.post("/api/v1/kali-tools/local_icmp_latency/health-check", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["tool_id"] == "local_icmp_latency"
    assert body["status"] == "available"
    assert body["details"]["binary"] == "builtin"
    assert isinstance(body["changes"], list)

    second = client.post("/api/v1/kali-tools/local_icmp_latency/health-check", headers=auth_headers).json()
    assert second["first_check"] is False

    history = client.get("/api/v1/kali-tools/local_icmp_latency/health", headers=auth_headers).json()
    assert len(history["checks"]) >= 2
    assert history["checks"][0]["status"] == "available"
    assert history["retention"] == 50


def test_unavailable_tool_is_reported_honestly(client, auth_headers):
    body = client.post("/api/v1/kali-tools/nmap/health-check", headers=auth_headers).json()
    # Platform-dependent (installed on Kali, absent on Windows): never faked.
    assert body["status"] in {"available", "unavailable", "incompatible"}
    if body["status"] != "available":
        assert body["reason"]


def test_health_check_all_and_catalog(client, auth_headers):
    all_res = client.post("/api/v1/kali-tools/health-check-all", headers=auth_headers)
    assert all_res.status_code == 200, all_res.text
    body = all_res.json()
    assert body["checked"] >= 20
    assert sum(body["by_status"].values()) == body["checked"]

    catalog = client.get("/api/v1/kali-tools", headers=auth_headers).json()
    assert catalog["tools"]
    assert all("health" in tool for tool in catalog["tools"])
    assert any(tool["health"]["status"] != "never_checked" for tool in catalog["tools"])


def test_unknown_tool_is_refused(client, auth_headers):
    res = client.post("/api/v1/kali-tools/not-a-real-tool/health-check", headers=auth_headers)
    assert res.status_code in {404, 503}


def test_health_rbac(client):
    create_user("viewer_health", "viewer")
    headers = _auth(client, "viewer_health", "ViewerPassword123!")
    assert client.get("/api/v1/kali-tools", headers=headers).status_code == 200
    assert client.post("/api/v1/kali-tools/nmap/health-check", headers=headers).status_code == 403
