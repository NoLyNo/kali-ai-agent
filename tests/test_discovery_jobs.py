"""Discovery Phase 1: persistent jobs, scope, cancellation and the inventory view."""

from __future__ import annotations

import time

from backend.database.base import get_session_factory
from backend.network.topology import upsert_host
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _wait_job(client, headers, job_id: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/api/v1/discovery/jobs/{job_id}", headers=headers).json()
        if job["status"] in {"completed", "cancelled", "failed"}:
            return job
        time.sleep(0.3)
    raise AssertionError("discovery job did not finish in time")


def test_discover_permission_is_distinct(client, auth_headers):
    create_user("viewer_disc", "viewer")
    create_user("operator_disc", "operator")
    viewer = _auth(client, "viewer_disc", "ViewerPassword123!")
    operator = _auth(client, "operator_disc", "ViewerPassword123!")

    denied = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32"}, headers=viewer)
    assert denied.status_code == 403, denied.text
    assert client.get("/api/v1/discovery/jobs", headers=viewer).status_code == 200

    # The operator has the dedicated 'discover' permission.
    allowed = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32"}, headers=operator)
    assert allowed.status_code == 202, allowed.text
    _wait_job(client, operator, allowed.json()["id"])


def test_scope_and_validation(client, auth_headers):
    out_of_scope = client.post("/api/v1/discovery/start", json={"cidr": "203.0.113.0/24"}, headers=auth_headers)
    assert out_of_scope.status_code == 403
    invalid = client.post("/api/v1/discovery/start", json={"cidr": "not-a-cidr"}, headers=auth_headers)
    assert invalid.status_code == 422
    bad_method = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32", "methods": ["quantum"]}, headers=auth_headers)
    assert bad_method.status_code == 422


def test_job_runs_and_inventory_is_exposed(client, auth_headers):
    started = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32", "timeout_ms": 500}, headers=auth_headers)
    assert started.status_code == 202, started.text
    job = _wait_job(client, auth_headers, started.json()["id"])
    assert job["status"] == "completed", job
    assert job["started_at"] and job["finished_at"]
    assert "attempts" in job["progress"]
    assert isinstance(job["progress"]["hosts"], int)

    jobs = client.get("/api/v1/discovery/jobs", headers=auth_headers).json()
    assert any(j["id"] == job["id"] for j in jobs)

    devices = client.get("/api/v1/discovery/devices", headers=auth_headers).json()
    assert isinstance(devices, list)
    for device in devices:
        assert {"identification_status", "management_status", "reachability", "services"} <= set(device)
        # Distinct lifecycle states are exposed separately, never conflated.
        assert device["management_status"] in {"unmanaged", "reachable", "authenticated", "managed"}


def test_identification_from_real_services(client, auth_headers):
    from backend.database.models import Service

    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        for port in (445, 3389):
            if not db.query(Service).filter(Service.host_id == host.id, Service.port == port, Service.protocol == "tcp").first():
                db.add(Service(host_id=host.id, port=port, protocol="tcp", state="open", name=f"svc{port}"))
        db.commit()
        host_id = host.id
    finally:
        db.close()

    res = client.post(f"/api/v1/discovery/devices/{host_id}/identify", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["device_type"] in {"windows_server", "workstation"}
    assert body["os_guess"] == "Windows"
    assert body["identification_status"] == "identified"
    assert 445 in body["matched_ports"]

    history = client.get(f"/api/v1/discovery/devices/{host_id}/identification-history", headers=auth_headers).json()["history"]
    assert history and history[0]["evidence"]["open_ports"]
    detail = client.get(f"/api/v1/discovery/devices/{host_id}", headers=auth_headers).json()
    assert "observations" in detail and "identification_history" in detail and "discovery_sources" in detail


def test_device_without_evidence_stays_unknown(client, auth_headers):
    from backend.database.models import Host

    db = get_session_factory()()
    try:
        host = Host(ip="10.95.0.1", status="up", discovery_source="test_fixture")
        db.add(host)
        db.commit()
        db.refresh(host)
        host_id = host.id
    finally:
        db.close()
    res = client.post(f"/api/v1/discovery/devices/{host_id}/identify", headers=auth_headers).json()
    assert res["device_type"] == "unknown"
    assert res["identification_status"] == "unknown"
    assert res["confidence"] == 0.0


def test_same_mac_creates_evidence_based_link():
    from backend.database.models import Host, TopologyEdge
    from backend.discovery.links import link_same_mac

    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture", "mac": "aa:bb:cc:00:11:22"})
        other = db.query(Host).filter(Host.ip == "10.94.0.1").first()
        if other is None:
            other = Host(ip="10.94.0.1", mac="aa:bb:cc:00:11:22", status="up", discovery_source="test_fixture")
            db.add(other)
            db.commit()
            db.refresh(other)

        first = link_same_mac(db, host, "aa:bb:cc:00:11:22")
        assert first["status"] == "duplicate_mac"
        assert first["duplicates"] >= 1
        edge = db.query(TopologyEdge).filter(TopologyEdge.relation == "same_l2_mac").first()
        assert edge is not None
        assert edge.evidence["basis"].startswith("même adresse MAC")

        second = link_same_mac(db, host, "aa:bb:cc:00:11:22")
        assert second["edges_created"] == 0  # no duplicate edge

        assert link_same_mac(db, host, None)["status"] == "no_mac"
    finally:
        db.close()


def test_operational_memory_exposes_device_lifecycle_counts(client, auth_headers):
    res = client.get("/api/v1/assistant/memory", headers=auth_headers)
    assert res.status_code == 200
    operational = res.json()["operational"]
    assert {"devices_identified", "devices_unknown", "devices_managed", "devices_without_management"} <= set(operational)
    assert operational["devices_identified"] + operational["devices_unknown"] >= operational["hosts"] - operational["devices_identified"]


def test_local_network_facts_reports_real_interfaces():
    from backend.tools.registry import tool_registry

    result = tool_registry.execute("local_network_facts", {}, actor="tester")
    assert result.status == "ok", result.error
    facts = result.parsed
    assert facts["interfaces"]
    assert all({"name", "type", "ipv4", "ipv6"} <= set(i) for i in facts["interfaces"])
    assert isinstance(facts["routes"], list)
    assert facts["default_gateway"] is None or isinstance(facts["default_gateway"], str)
    assert any(addr["prefix"] is not None for i in facts["interfaces"] for addr in i["ipv4"])


def test_derive_scopes_authorizes_only_full_subnets(monkeypatch):
    from backend.core.config import get_settings
    from backend.discovery.scopes import derive_scopes
    from backend.security.policy import policy_guard

    monkeypatch.setenv("AUTHORIZED_NETWORKS", "192.168.1.0/24,10.0.0.0/16")
    get_settings.cache_clear()
    policy_guard.settings = get_settings()
    try:
        facts = {
            "default_gateway": "192.168.1.1",
            "routes": [],
            "interfaces": [
                {"name": "eth0", "type": "ethernet", "is_up": True, "ipv4": [{"address": "192.168.1.51", "prefix": 24}], "ipv6": []},
                {"name": "eth1", "type": "ethernet", "is_up": True, "ipv4": [{"address": "172.16.5.10", "prefix": 16}], "ipv6": []},
                {"name": "eth2", "type": "ethernet", "is_up": True, "ipv4": [{"address": "10.0.0.5", "prefix": 16}], "ipv6": []},
                {"name": "eth3", "type": "ethernet", "is_up": False, "ipv4": [{"address": "192.168.1.60", "prefix": 24}], "ipv6": []},
            ],
        }
        result = derive_scopes(facts, db=None, guard=policy_guard)
        by_cidr = {s["cidr"]: s for s in result["scopes"]}
        assert by_cidr["192.168.1.0/24"]["eligible"] is True
        assert by_cidr["192.168.1.0/24"]["runnable"] is True
        assert by_cidr["172.16.0.0/16"]["eligible"] is False
        assert "172.16.0.0/16" in result["proposed"]
        assert by_cidr["10.0.0.0/16"]["eligible"] is True
        assert by_cidr["10.0.0.0/16"]["runnable"] is False  # too large for one automatic scope
        assert "192.168.1.0/24" in result["eligible"]
        assert "eth3" not in {s["interface"] for s in result["scopes"]}  # down interface skipped
        assert "aucun scan" in result["note"].lower()
    finally:
        monkeypatch.setenv("AUTHORIZED_NETWORKS", "127.0.0.1/32")
        get_settings.cache_clear()
        policy_guard.settings = get_settings()


def test_local_scopes_endpoint(client, auth_headers):
    res = client.get("/api/v1/discovery/local-scopes", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "ok"
    assert isinstance(body["interfaces"], list) and len(body["interfaces"]) >= 1
    assert isinstance(body["scopes"], list)
    assert "authorized_networks" in body
    assert body["note"]


def test_auto_discovery_requires_authorized_local_scope(client, auth_headers):
    res = client.post("/api/v1/discovery/auto/start", headers=auth_headers)
    # Loopback is 127.0.0.0/8 while only 127.0.0.1/32 is authorized in tests:
    # nothing runnable, so it must refuse and propose instead of scanning.
    if res.status_code == 202:
        job = _wait_job(client, auth_headers, res.json()["id"])
        assert job["mode"] == "auto"
    else:
        assert res.status_code == 422, res.text
        context = res.json()["detail"]["context"]
        assert context["hint"]
        assert isinstance(context["detected"], list)
        assert any(scope.startswith("127.") for scope in context["detected"])


def test_auto_discovery_runs_with_runnable_scope(monkeypatch, client, auth_headers):
    import backend.discovery.scopes as scopes_module

    monkeypatch.setattr(
        scopes_module,
        "derive_scopes",
        lambda facts, db=None, guard=None: {
            "runnable": ["127.0.0.1/32"],
            "eligible": ["127.0.0.1/32"],
            "proposed": [],
            "scopes": [{"cidr": "127.0.0.1/32", "eligible": True, "runnable": True}],
            "authorized_networks": ["127.0.0.1/32"],
            "note": "scopes simulés pour le test",
        },
    )
    res = client.post("/api/v1/discovery/auto/start", headers=auth_headers)
    assert res.status_code == 202, res.text
    body = res.json()
    assert body["mode"] == "auto"
    assert body["scopes"] == ["127.0.0.1/32"]
    job = _wait_job(client, auth_headers, body["id"])
    assert job["status"] == "completed", job
    assert job["progress"]["scopes"][0]["cidr"] == "127.0.0.1/32"


def test_extended_discovery_validates_subnets(client, auth_headers):
    denied = client.post("/api/v1/discovery/extended/start", json={"subnets": ["203.0.113.0/24"]}, headers=auth_headers)
    assert denied.status_code == 403
    allowed = client.post("/api/v1/discovery/extended/start", json={"subnets": ["127.0.0.1/32"]}, headers=auth_headers)
    assert allowed.status_code == 202, allowed.text
    assert allowed.json()["mode"] == "extended"
    _wait_job(client, auth_headers, allowed.json()["id"])


def test_merge_deduplicates_sources():
    from backend.discovery.engine import merge_observations

    merged = merge_observations(
        [
            {"ip": "127.0.0.1", "source": "arp", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "TestVendor"},
            {"ip": "127.0.0.1", "source": "icmp"},
            {"ip": "127.0.0.1", "source": "tcp", "ports": [80]},
            {"ip": "127.0.0.2", "source": "icmp"},
        ]
    )
    assert len(merged) == 2
    first = merged["127.0.0.1"]
    assert first["source_count"] == 3
    assert first["vendor"] == "TestVendor" and first["mac"]
    assert first["identification_status"] == "identified"
    assert first["ports"] == {80}
    assert merged["127.0.0.2"]["identification_status"] == "unknown"
    assert first["confidence"] > merged["127.0.0.2"]["confidence"]


def _mock_arp(monkeypatch):
    """Mocked device data for software tests - never presented as real discovery."""
    from backend.tools import registry as registry_module
    from backend.tools.base import ToolResult

    def fake_execute(name, kwargs, actor="system", db=None):
        if name == "local_arp_table":
            return ToolResult(
                tool=name,
                status="ok",
                parsed={"hosts": [{"ip": "127.0.0.1", "mac": "08:00:27:aa:bb:cc", "vendor": "TestCorp"}]},
                command_display="local_arp_table()",
                return_code=0,
            )
        return ToolResult(tool=name, status="unavailable", error="hors test", command_display=f"{name}()")

    monkeypatch.setattr(registry_module.tool_registry, "execute", fake_execute)


def test_job_persists_merged_observations(monkeypatch, client, auth_headers):
    from backend.database.models import DeviceDiscoverySource, DeviceObservation, Host

    _mock_arp(monkeypatch)
    started = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32", "methods": ["arp"]}, headers=auth_headers)
    assert started.status_code == 202, started.text
    job = _wait_job(client, auth_headers, started.json()["id"])
    assert job["status"] == "completed", job
    assert job["progress"]["tool_used"] == "local_arp_table"
    assert job["progress"]["observations"] >= 1

    devices = client.get("/api/v1/discovery/devices", headers=auth_headers).json()
    loopback = next(d for d in devices if d["ip"] == "127.0.0.1")
    assert loopback["vendor"] == "TestCorp"
    assert loopback["identification_status"] == "identified"

    db = get_session_factory()()
    try:
        observations = db.query(DeviceObservation).filter(DeviceObservation.host_id == loopback["host_id"]).all()
        assert observations and observations[0].source == "arp"
        counter = db.query(DeviceDiscoverySource).filter(DeviceDiscoverySource.host_id == loopback["host_id"], DeviceDiscoverySource.source == "arp").first()
        assert counter is not None
        before = counter.observations_count
    finally:
        db.close()

    second = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32", "methods": ["arp"]}, headers=auth_headers).json()
    _wait_job(client, auth_headers, second["id"])
    db = get_session_factory()()
    try:
        counter = db.query(DeviceDiscoverySource).filter(DeviceDiscoverySource.host_id == loopback["host_id"], DeviceDiscoverySource.source == "arp").first()
        assert counter.observations_count > before
        assert db.query(Host).filter(Host.ip == "127.0.0.1").count() == 1  # no duplicate device
    finally:
        db.close()


def test_exclusions_are_respected(monkeypatch, client, auth_headers):
    _mock_arp(monkeypatch)
    started = client.post(
        "/api/v1/discovery/start",
        json={"cidr": "127.0.0.1/32", "methods": ["arp"], "exclusions": ["127.0.0.1/32"]},
        headers=auth_headers,
    ).json()
    job = _wait_job(client, auth_headers, started["id"])
    assert job["progress"]["hosts"] == 0
    assert job["progress"]["excluded_ips"] == 1


def test_cancellation_is_cooperative(monkeypatch, client, auth_headers):
    from backend.discovery import engine as engine_module
    from backend.discovery import jobs as jobs_module

    def slow_run(db, *, target, methods=None, exclusions=None, actor="system", job_id=None):
        for _ in range(40):
            if jobs_module.discovery_job_manager.stop_requested:
                break
            time.sleep(0.05)
        return {"target": target, "devices": [], "tool_used": None, "attempts": []}

    monkeypatch.setattr(engine_module, "run_discovery", slow_run)

    started = client.post("/api/v1/discovery/start", json={"cidr": "127.0.0.1/32"}, headers=auth_headers).json()
    time.sleep(0.2)
    cancelled = client.post(f"/api/v1/discovery/jobs/{started['id']}/cancel", headers=auth_headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["stop_requested"] is True
    job = _wait_job(client, auth_headers, started["id"])
    assert job["status"] == "cancelled", job
