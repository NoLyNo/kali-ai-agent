"""Security Intelligence: attack surface analysis over the real inventory."""

from __future__ import annotations

from backend.core.config import BACKUP_DIR
from backend.database.base import get_session_factory
from backend.database.models import Service
from backend.network.topology import upsert_host


def _host_with_services(ports: dict[int, str]) -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        for port, state in ports.items():
            existing = db.query(Service).filter(Service.host_id == host.id, Service.port == port, Service.protocol == "tcp").first()
            if existing is None:
                db.add(Service(host_id=host.id, port=port, protocol="tcp", state=state, name=f"svc{port}"))
            else:
                existing.state = state
        db.commit()
        return host.id
    finally:
        db.close()


def test_analyze_detects_management_and_legacy_services(client, auth_headers):
    _host_with_services({22: "open", 23: "open", 445: "open", 9441: "closed"})
    res = client.post("/api/v1/attack-surface/analyze", json={"target": "127.0.0.1"}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["hosts_analyzed"] >= 1
    assert body["by_kind"].get("management_interface", 0) >= 2  # 22 and 23
    assert body["by_kind"].get("unnecessary_service", 0) >= 1  # telnet 23
    assert body["not_determined"]
    assert "aucun changement" in body["note"]

    findings = client.get("/api/v1/attack-surface/findings", headers=auth_headers).json()
    telnet = [f for f in findings if f["port"] == 23]
    assert telnet and telnet[0]["severity"] == "critical"
    assert telnet[0]["recommendation"]

    # Idempotent: a second analysis never duplicates findings.
    second = client.post("/api/v1/attack-surface/analyze", json={"target": "127.0.0.1"}, headers=auth_headers).json()
    findings_after = client.get("/api/v1/attack-surface/findings", headers=auth_headers).json()
    assert len(findings_after) == len(findings)
    assert second["findings"] == body["findings"]


def test_analyze_refuses_out_of_scope(client, auth_headers):
    res = client.post("/api/v1/attack-surface/analyze", json={"target": "203.0.113.9"}, headers=auth_headers)
    assert res.status_code == 403


def test_weak_admin_config_is_reported(client, auth_headers):
    host_id = _host_with_services({22: "open"})
    seeds = BACKUP_DIR / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    seed = seeds / "asm_weak.conf"
    seed.write_text("ip http server\nline vty 0 4\n transport input telnet\nsnmp-server community public RO\n", encoding="utf-8")
    try:
        collected = client.post("/api/v1/backups", json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": seed.name}, headers=auth_headers)
        assert collected.status_code == 200, collected.text
        body = client.post("/api/v1/attack-surface/analyze", json={"target": "127.0.0.1"}, headers=auth_headers).json()
        assert body["by_kind"].get("weak_admin", 0) >= 1
        findings = client.get("/api/v1/attack-surface/findings?status=open", headers=auth_headers).json()
        weak = next(f for f in findings if f["kind"] == "weak_admin")
        assert any("HTTP" in marker for marker in weak["evidence"]["markers"])
    finally:
        seed.unlink(missing_ok=True)


def test_assets_and_status_update(client, auth_headers):
    _host_with_services({22: "open"})
    assets = client.get("/api/v1/attack-surface/assets", headers=auth_headers).json()
    loopback = next(a for a in assets if a["ip"] == "127.0.0.1")
    assert loopback["service_count"] >= 1
    assert loopback["public_ip"] is False

    client.post("/api/v1/attack-surface/analyze", json={"target": "127.0.0.1"}, headers=auth_headers)
    finding = client.get("/api/v1/attack-surface/findings", headers=auth_headers).json()[0]
    updated = client.patch(f"/api/v1/attack-surface/findings/{finding['id']}", json={"status": "accepted_risk"}, headers=auth_headers)
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "accepted_risk"
    invalid = client.patch(f"/api/v1/attack-surface/findings/{finding['id']}", json={"status": "hacked"}, headers=auth_headers)
    assert invalid.status_code == 422
