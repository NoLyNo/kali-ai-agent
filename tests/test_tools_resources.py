"""Phase 2: Kali Tool Manager fiches + Resource Manager gate."""

from __future__ import annotations

from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_tool_catalog_reports_real_status(client, auth_headers):
    res = client.get("/api/v1/tools/catalog", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["counts"]["total"] >= 20
    assert set(body["counts"]["by_team"]) <= {"red", "blue", "purple", "core"}
    fiche = next(t for t in body["tools"] if t["tool_id"] == "nmap")
    for key in (
        "tool_id", "name", "executable", "category", "team", "risk_level", "capabilities",
        "supported_modes", "output_format", "dependencies", "installed", "version",
        "permissions_ok", "available", "reason", "enabled", "timeout_seconds",
    ):
        assert key in fiche, key
    # Honest status on every platform: available implies installed, else a reason exists.
    if fiche["available"]:
        assert fiche["installed"] is True
    else:
        assert fiche["reason"]
    assert fiche["team"] == "red"
    for tool in body["tools"]:
        if not tool["available"]:
            assert tool["reason"], tool["name"]


def test_tool_disable_blocks_execution(client, auth_headers):
    from backend.tools.registry import tool_registry

    disabled = client.patch("/api/v1/tools/local_icmp_latency/enabled", json={"enabled": False}, headers=auth_headers)
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["enabled"] is False
    blocked = tool_registry.execute("local_icmp_latency", {"target": "127.0.0.1"}, actor="tester")
    assert blocked.status == "disabled"
    assert "désactivé" in blocked.error.lower()

    enabled = client.patch("/api/v1/tools/local_icmp_latency/enabled", json={"enabled": True}, headers=auth_headers)
    assert enabled.status_code == 200
    allowed = tool_registry.execute("local_icmp_latency", {"target": "127.0.0.1"}, actor="tester")
    assert allowed.status == "ok"
    assert allowed.parsed["reachable"] is True


def test_tool_toggle_requires_admin(client):
    create_user("viewer_tools", "viewer")
    headers = _auth(client, "viewer_tools", "ViewerPassword123!")
    denied = client.patch("/api/v1/tools/nmap/enabled", json={"enabled": False}, headers=headers)
    assert denied.status_code == 403


def test_resources_status_real_metrics(client, auth_headers):
    res = client.get("/api/v1/resources/status", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["profile"] in {"light", "standard", "advanced"}
    assert set(body["profiles"]) == {"light", "standard", "advanced"}
    assert body["ram"]["total_mb"] > 0
    assert 0 < body["ram"]["available_mb"] <= body["ram"]["total_mb"]
    assert body["ram"]["min_free_required_mb"] > 0
    assert body["disk"]["total_gb"] > 0
    assert body["concurrency"]["limit"] >= 1
    assert body["status"] in {"ok", "warn", "critical"}
    assert body["process"]["rss_mb"] > 0


def test_resources_gate_throttles_when_ram_requirement_unreachable(monkeypatch):
    from backend.core.config import get_settings
    from backend.tools.registry import tool_registry

    monkeypatch.setenv("MIN_FREE_RAM_MB", "99999999")
    get_settings.cache_clear()
    try:
        res = tool_registry.execute("local_icmp_latency", {"target": "127.0.0.1"}, actor="tester")
        assert res.status == "throttled", res
        assert "RAM" in res.error
    finally:
        monkeypatch.delenv("MIN_FREE_RAM_MB", raising=False)
        get_settings.cache_clear()
