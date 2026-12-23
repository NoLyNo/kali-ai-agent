"""Kali Tool Manager Phase 2: compatibility engine and tool intelligence."""

from __future__ import annotations

COMPAT_STATUSES = {"INSTALLED", "NOT_INSTALLED", "AVAILABLE", "UNAVAILABLE", "VERSION_UNKNOWN", "DEPENDENCY_MISSING", "INCOMPATIBLE", "DISABLED"}


def test_compatibility_reports_real_status(client, auth_headers):
    res = client.get("/api/v1/kali-tools/local_icmp_latency/compatibility", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] in COMPAT_STATUSES
    checks = {c["check"]: c for c in body["checks"]}
    assert checks["existe dans la liste blanche"]["ok"] is True
    assert checks["sortie exploitable"]["ok"] is True
    if body["status"] == "AVAILABLE":
        assert all(c["ok"] for c in body["checks"])

    nmap = client.get("/api/v1/kali-tools/nmap/compatibility", headers=auth_headers).json()
    assert nmap["status"] in COMPAT_STATUSES
    if nmap["status"] != "AVAILABLE":
        assert nmap["reason"]


def test_disabled_tool_is_reported_as_disabled(client, auth_headers):
    client.patch("/api/v1/tools/local_icmp_latency/enabled", json={"enabled": False}, headers=auth_headers)
    try:
        body = client.get("/api/v1/kali-tools/local_icmp_latency/compatibility", headers=auth_headers).json()
        assert body["status"] == "DISABLED"
        assert body["enabled"] is False
    finally:
        client.patch("/api/v1/tools/local_icmp_latency/enabled", json={"enabled": True}, headers=auth_headers)


def test_missing_dependency_is_detected(client, auth_headers):
    body = client.get("/api/v1/kali-tools/greenbone/compatibility", headers=auth_headers).json()
    assert body["status"] == "DEPENDENCY_MISSING", body
    assert "gvm-cli" in body["reason"]


def test_compare_and_select_are_explained(client, auth_headers):
    compare = client.get("/api/v1/kali-tools/intelligence/compare?capability=packet_capture", headers=auth_headers).json()
    assert compare["capability"] == "packet_capture"
    assert len(compare["tools"]) >= 2
    assert all({"tool_id", "available", "risk", "compatibility"} <= set(t) for t in compare["tools"])
    assert compare["deterministic"] is True

    select = client.get("/api/v1/kali-tools/intelligence/select?capability=host_discovery", headers=auth_headers).json()
    assert select["explanation"]
    assert select["deterministic"] is True
    if select["selected"]:
        assert select["selected"]["available"] is True


def test_resource_estimate_and_conflicts(client, auth_headers):
    estimate = client.get("/api/v1/kali-tools/intelligence/estimate?tool_id=nmap&target_count=4", headers=auth_headers)
    assert estimate.status_code == 200, estimate.text
    body = estimate.json()
    assert body["estimated_ram_mb"] > 0
    assert body["assumptions"]
    assert body["estimated_duration_seconds"] <= 30

    conflicts = client.post("/api/v1/kali-tools/intelligence/conflicts", json={"tool_ids": ["tshark", "tcpdump"]}, headers=auth_headers)
    assert conflicts.status_code == 200, conflicts.text
    payload = conflicts.json()
    assert payload["conflicts"]
    assert payload["safe_to_run_together"] is False

    single = client.post("/api/v1/kali-tools/intelligence/conflicts", json={"tool_ids": ["local_arp_table"]}, headers=auth_headers).json()
    assert single["conflicts"] == []
    assert single["safe_to_run_together"] is True
