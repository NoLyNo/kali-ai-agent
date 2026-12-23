"""Phase 9: the five additional agents dispatched through the real orchestrator."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import Service
from backend.network.topology import upsert_host


def _loopback_host() -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        return host.id
    finally:
        db.close()


def _dispatch(client, auth_headers, agent: str, action: str, payload: dict | None = None) -> dict:
    res = client.post("/api/v1/tasks", json={"agent": agent, "action": action, "payload": payload or {}}, headers=auth_headers)
    assert res.status_code == 200, res.text
    return res.json()


def test_network_architect_agent(client, auth_headers):
    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        if not db.query(Service).filter(Service.host_id == host_id, Service.port == 445, Service.protocol == "tcp").first():
            db.add(Service(host_id=host_id, port=445, protocol="tcp", state="open", name="smb"))
            db.commit()
    finally:
        db.close()

    out = _dispatch(client, auth_headers, "NetworkArchitectAgent", "analyze_topology")
    assert out["status"] == "ok", out
    data = out["data"]
    assert data["hosts"] >= 1
    assert data["exposed_hosts"]
    assert data["findings"]
    assert data["evidence_basis"].startswith("Tables")

    plan = _dispatch(client, auth_headers, "NetworkArchitectAgent", "plan_segmentation")
    assert plan["status"] == "ok"
    assert plan["data"]["zones"]
    assert plan["data"]["inter_zone_rules"]


def test_network_architect_compares_architecture(client, auth_headers):
    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        if not db.query(Service).filter(Service.host_id == host_id, Service.port == 445, Service.protocol == "tcp").first():
            db.add(Service(host_id=host_id, port=445, protocol="tcp", state="open", name="smb"))
            db.commit()
    finally:
        db.close()

    res = client.post("/api/v1/security-intelligence/architecture/compare", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "ok", body
    data = body["data"]
    assert {"current", "recommended", "comparison", "roadmap_steps", "evidence_basis"} <= set(data)
    assert data["current"]["hosts"] >= 1
    # Depends on the hosts created by other tests in the shared DB: just require a real boolean.
    assert isinstance(data["current"]["same_subnet"], bool)
    assert isinstance(data["current"]["zones_observed"], list)
    assert len(data["comparison"]) >= 4
    assert all({"aspect", "current", "recommended", "benefit", "cost", "risk", "dependency"} <= set(row) for row in data["comparison"])
    assert data["recommended"]["zones"]
    assert data["recommended"]["rules"]
    assert "aucune modification" in data["note"].lower()


def test_firewall_agent_exposure_and_saved_config(client, auth_headers):
    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        if not db.query(Service).filter(Service.host_id == host_id, Service.port == 23, Service.protocol == "tcp").first():
            db.add(Service(host_id=host_id, port=23, protocol="tcp", state="open", name="telnet"))
            db.commit()
    finally:
        db.close()

    exposure = _dispatch(client, auth_headers, "FirewallSecurityAgent", "analyze_exposure")
    assert exposure["status"] == "ok"
    rows = exposure["data"]["exposed_services"]
    assert any(r["port"] == 23 and r["severity"] == "critical" for r in rows)

    config = _dispatch(client, auth_headers, "FirewallSecurityAgent", "audit_saved_config")
    assert config["status"] == "ok"
    assert config["data"]["status"] in {"ok", "unavailable"}


def test_ad_agent_analyzes_export_honestly(client, auth_headers):
    unavailable = _dispatch(client, auth_headers, "ActiveDirectorySecurityAgent", "analyze_export")
    assert unavailable["status"] == "ok"
    assert unavailable["data"]["status"] == "unavailable"
    assert "export" in unavailable["data"]["reason"].lower() or "BloodHound" in unavailable["data"]["reason"]

    accounts = [
        {"username": "adm1", "enabled": True, "admin": True, "password_never_expires": True, "last_logon_days": 200},
        {"username": "svc1", "enabled": True, "spn": True},
        {"username": "legacy", "enabled": True, "kerberos_preauth": False},
    ]
    analyzed = _dispatch(client, auth_headers, "ActiveDirectorySecurityAgent", "analyze_export", {"accounts": accounts})
    assert analyzed["status"] == "ok"
    data = analyzed["data"]
    assert data["accounts_analyzed"] == 3
    titles = {f["title"] for f in data["findings"]}
    assert "Comptes AS-REP roastables (pré-auth désactivée)" in titles
    assert "Comptes Kerberoastables (SPN)" in titles
    assert "Admins inactifs depuis > 90 jours" in titles


def test_incident_response_agent_triage(client, auth_headers):
    incident = client.post("/api/v1/soc/incidents", json={"title": "Force brute SSH", "severity": "high"}, headers=auth_headers).json()
    out = _dispatch(client, auth_headers, "IncidentResponseAgent", "triage", {"incident_id": incident["id"]})
    assert out["status"] == "ok", out
    data = out["data"]
    assert data["playbook"]["key"] == "ssh_bruteforce"
    assert data["triage"]["severity"] == "high"
    assert data["next_action"]

    missing = _dispatch(client, auth_headers, "IncidentResponseAgent", "triage", {"incident_id": "does-not-exist"})
    assert missing["data"]["status"] == "unavailable"


def test_compliance_agent_evaluate(client, auth_headers):
    out = _dispatch(client, auth_headers, "ComplianceAgent", "evaluate")
    assert out["status"] == "ok", out
    data = out["data"]
    assert data["total"] >= 8
    assert 0 <= data["score_pct"] <= 100
    assert data["overall"] in {"conforme", "partiel", "non conforme"}
    assert all({"control", "status", "evidence"} <= set(c) for c in data["controls"])
    assert any(c["control"].startswith("MFA") for c in data["controls"])
