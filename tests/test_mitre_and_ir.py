"""Phase 6: MITRE ATT&CK catalog, finding history and incident-response playbooks."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import CVE, Host, Service
from backend.network.topology import upsert_host


def _loopback_host() -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        return host.id
    finally:
        db.close()


def test_mitre_catalog_and_lookup(client, auth_headers):
    from backend.knowledge.mitre import lookup

    res = client.get("/api/v1/mitre/techniques", headers=auth_headers)
    assert res.status_code == 200, res.text
    items = res.json()["techniques"]
    assert any(t["id"] == "T1021.002" for t in items)
    filtered = client.get("/api/v1/mitre/techniques?q=smb", headers=auth_headers).json()["techniques"]
    assert filtered and all("smb" in (t["name"] + t["id"] + t["tactic"]).lower() for t in filtered)

    assert lookup("T1021.002 (SMB/Windows Admin Shares)")["name"] == "SMB/Windows Admin Shares"
    assert lookup("T9999")["name"].startswith("Technique hors catalogue")
    assert lookup("") is None


def test_finding_history_from_audit_log(client, auth_headers):
    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        service = Service(host_id=host_id, port=9200, protocol="tcp", state="open", name="test", product="HistoryProd", version="1.0")
        db.add(service)
        if db.get(CVE, "CVE-2026-8888") is None:
            db.add(CVE(cve_id="CVE-2026-8888", description="History test", cvss_score=6.5, affected_cpe=["cpe:2.3:a:vendor:historyprod:1.0"], affected_versions=["1.0"], source="offline_import"))
        db.commit()
    finally:
        db.close()

    assert client.post("/api/v1/vulnerabilities/correlate", headers=auth_headers).status_code == 200
    findings = client.get("/api/v1/vulnerabilities", headers=auth_headers).json()
    finding = next(f for f in findings if f["cve_id"] == "CVE-2026-8888")
    updated = client.patch(
        f"/api/v1/vulnerabilities/{finding['id']}/status",
        json={"status": "false_positive", "evidence": {}, "note": "Vérifié : non applicable"},
        headers=auth_headers,
    )
    assert updated.status_code == 200, updated.text

    history = client.get(f"/api/v1/vulnerabilities/{finding['id']}/history", headers=auth_headers)
    assert history.status_code == 200, history.text
    body = history.json()
    assert body["current"]["status"] == "false_positive"
    assert any(entry["action"] == "finding.status_change" for entry in body["history"])
    assert all("actor" in entry and "at" in entry for entry in body["history"])

    missing = client.get("/api/v1/vulnerabilities/doesnotexist/history", headers=auth_headers)
    assert missing.status_code == 404


def test_incident_playbooks(client, auth_headers):
    incident = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Force brute SSH détectée", "severity": "high", "description": "ssh brute force"},
        headers=auth_headers,
    )
    assert incident.status_code == 201, incident.text
    playbook = client.get(f"/api/v1/soc/incidents/{incident.json()['id']}/playbook", headers=auth_headers)
    assert playbook.status_code == 200, playbook.text
    body = playbook.json()
    assert body["key"] == "ssh_bruteforce"
    assert len(body["steps"]) >= 4
    assert any(step["approval_required"] for step in body["steps"])
    assert "jamais" in body["notice"].lower() or "n'exécute" in body["notice"].lower()

    catalog = client.get("/api/v1/soc/playbooks", headers=auth_headers).json()
    assert {"default", "ssh_bruteforce", "malware", "config_drift"} <= {p["key"] for p in catalog["playbooks"]}
