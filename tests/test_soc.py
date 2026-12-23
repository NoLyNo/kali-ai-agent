"""Phase 4 Blue Team SOC: log ingestion, incident lifecycle and YARA analysis."""

from __future__ import annotations

import pytest

from backend.security.yara_engine import yara_engine
from tests.helpers import create_user

SAMPLE_LOG = """Dec 22 10:00:01 kali sshd[123]: Failed password for invalid user root from 203.0.113.9 port 4242 ssh2
Dec 22 10:00:02 kali sshd[123]: Failed password for invalid user root from 203.0.113.9 port 4243 ssh2
Dec 22 10:00:03 kali sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 4244 ssh2
Dec 22 10:00:04 kali sshd[123]: Failed password for kali from 203.0.113.9 port 4245 ssh2
Dec 22 10:00:05 kali sshd[123]: Failed password for kali from 203.0.113.9 port 4246 ssh2
Dec 22 10:00:06 kali sshd[123]: Accepted publickey for kali from 203.0.113.9 port 4247 ssh2
Dec 22 10:00:07 kali sudo: pam_unix(sudo:auth): authentication failure; logname=kali
ceci n'est pas une ligne syslog
"""


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_log_ingestion_detects_bruteforce_and_success(client, auth_headers):
    res = client.post(
        "/api/v1/soc/logs/ingest",
        files={"file": ("auth.log", SAMPLE_LOG)},
        data={"source": "auth.log"},
        headers=auth_headers,
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["imported"] == 7
    assert body["skipped"] == 1
    assert body["by_type"]["ssh_failed_login"] == 5
    rules = {d["rule"] for d in body["detections"]}
    assert "E001_SSH_BRUTE_FORCE" in rules
    assert "E003_SUCCESS_AFTER_FAILURES" in rules
    assert body["alerts_created"] >= 2

    incidents = client.get("/api/v1/soc/incidents", headers=auth_headers).json()
    assert any(i["source"] == "log_detection" for i in incidents)
    events = client.get("/api/v1/soc/events", headers=auth_headers).json()
    assert any(e["event_type"] == "ssh_failed_login" and e["source_ip"] == "203.0.113.9" for e in events)


def test_log_ingestion_rejects_unparseable_content(client, auth_headers):
    res = client.post("/api/v1/soc/logs/ingest", files={"file": ("random.txt", "hello\nworld\n")}, headers=auth_headers)
    assert res.status_code == 200
    assert res.json()["imported"] == 0
    assert res.json()["skipped"] == 2


def test_incident_lifecycle(client, auth_headers):
    created = client.post(
        "/api/v1/soc/incidents",
        json={"title": "Test incident", "severity": "medium", "description": "créé par test"},
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["id"]
    assert created.json()["status"] == "new"

    patched = client.patch(
        f"/api/v1/soc/incidents/{incident_id}",
        json={"status": "investigating", "assignee": "admin", "note": "prise en charge"},
        headers=auth_headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["status"] == "investigating"
    assert patched.json()["assignee"] == "admin"

    resolved = client.patch(
        f"/api/v1/soc/incidents/{incident_id}",
        json={"status": "resolved", "resolution": "corrigé"},
        headers=auth_headers,
    )
    assert resolved.status_code == 200
    assert resolved.json()["resolution"] == "corrigé"
    assert len(resolved.json()["timeline"]) >= 3

    invalid = client.patch(f"/api/v1/soc/incidents/{incident_id}", json={"status": "hacked"}, headers=auth_headers)
    assert invalid.status_code == 422

    create_user("viewer_soc", "viewer")
    viewer_headers = _auth(client, "viewer_soc", "ViewerPassword123!")
    denied = client.post("/api/v1/soc/incidents", json={"title": "Refusé"}, headers=viewer_headers)
    assert denied.status_code == 403


def test_yara_status_reports_real_engine(client, auth_headers):
    status = client.get("/api/v1/soc/yara/status", headers=auth_headers).json()
    assert set(status) >= {"available", "rule_count", "rules", "reason"}
    if status["available"]:
        assert status["rule_count"] == len(status["rules"]) == 5
    else:
        assert status["reason"]


@pytest.mark.skipif(not yara_engine.available, reason="yara-python not installed")
def test_yara_detects_webshell_and_clean_sample(client, auth_headers):
    malicious = b"<?php eval($_POST['cmd']); ?>"
    res = client.post("/api/v1/soc/yara/scan", files={"file": ("shell.php", malicious)}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["matched"] is True
    assert any(m["rule"] == "PHP_Webshell" for m in body["matches"])
    assert len(body["sha256"]) == 64

    clean = b"hello world, nothing dangerous here"
    res2 = client.post("/api/v1/soc/yara/scan", files={"file": ("note.txt", clean)}, headers=auth_headers)
    assert res2.status_code == 200
    assert res2.json()["matched"] is False


def test_soc_overview(client, auth_headers):
    res = client.get("/api/v1/soc/overview", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert {"incidents", "events", "alerts_open", "yara"} <= set(body)
    assert body["incidents"]["total"] >= 1
