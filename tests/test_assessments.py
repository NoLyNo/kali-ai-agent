"""Phases 1-4: platform self-audit, Red/Blue/Purple team assessments."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.database.base import get_session_factory
from backend.database.models import Alert, AttackPath, Host, Service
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


# ── Phase 1 ──

def test_jwt_secret_issue_detection():
    from backend.core.config import jwt_secret_issue

    assert jwt_secret_issue("CHANGE_ME_GENERATE_WITH_python") is not None
    assert jwt_secret_issue("dev-only-change-me-via-env") is not None
    assert jwt_secret_issue("short") is not None
    assert jwt_secret_issue("x" * 48) is None


def test_login_rate_limited_after_failures(client):
    from backend.security.ratelimit import login_limiter

    create_user("ratelimit_probe", "viewer", "CorrectPassword123!")
    login_limiter.clear()
    for _ in range(5):
        bad = client.post("/api/v1/auth/login", json={"username": "ratelimit_probe", "password": "wrong-password"})
        assert bad.status_code == 401, bad.text
    blocked = client.post("/api/v1/auth/login", json={"username": "ratelimit_probe", "password": "CorrectPassword123!"})
    assert blocked.status_code == 429, blocked.text
    assert blocked.json()["detail"]["code"] == "RATE_LIMITED"
    assert blocked.json()["detail"]["context"]["retry_after_seconds"] >= 1
    login_limiter.clear()


def test_platform_security_audit_endpoint(client, auth_headers):
    from backend.core.config import get_settings

    res = client.get("/api/v1/platform/security-audit", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["checks"] and body["checks_total"] == len(body["checks"])
    assert body["global_severity"] in {"critical", "high", "medium", "low", "info"}
    for check in body["checks"]:
        assert set(check) >= {"id", "title", "severity", "status", "proof"}
        assert check["severity"] in {"critical", "high", "medium", "low", "info"}
        assert check["status"] in {"pass", "warn", "fail"}
    ids = {c["id"] for c in body["checks"]}
    assert {"JWT_SECRET", "RBAC", "AUDIT_LOG", "ARG_VALIDATION", "NO_SHELL", "DEPS_OK"} & ids
    # The secret value itself must never appear in the report
    assert get_settings().jwt_secret not in res.text


# ── Phase 2 ──

def test_redteam_run_produces_hypotheses(client, auth_headers):
    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        if not db.query(Service).filter(Service.host_id == host_id, Service.port == 445).first():
            db.add(Service(host_id=host_id, port=445, protocol="tcp", state="open", name="microsoft-ds"))
            db.commit()
    finally:
        db.close()

    denied = client.post("/api/v1/redteam/run", json={"target": "198.51.100.9"}, headers=auth_headers)
    assert denied.status_code == 403, denied.text

    res = client.post("/api/v1/redteam/run", json={"target": "127.0.0.1", "deep": False}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["attack_paths"], body
    assert "HYPOTHÈSES" in body["notice"]
    smb = [p for p in body["attack_paths"] if "SMB" in p["title"]]
    assert smb and smb[0]["hypothesis"] is True
    assert smb[0]["technique"].startswith("T1021.002")

    stored = client.get("/api/v1/redteam/attack-paths", headers=auth_headers).json()
    assert any(p["id"] == smb[0]["id"] and p["hypothesis"] for p in stored)


# ── Phase 3 ──

def test_blue_team_baseline_capture_and_lynis(client, auth_headers):
    from backend.assessments.blueteam import _interfaces

    first = client.post("/api/v1/blueteam/baseline", headers=auth_headers)
    assert first.status_code == 200, first.text
    assert first.json()["diff"] is None  # very first baseline has nothing to compare

    host_id = _loopback_host()
    db = get_session_factory()()
    try:
        db.add(Service(host_id=host_id, port=9099, protocol="tcp", state="open", name="baseline-new"))
        db.commit()
    finally:
        db.close()

    second = client.post("/api/v1/blueteam/baseline", headers=auth_headers)
    assert second.status_code == 200, second.text
    diff = second.json()["diff"]
    assert any(":9099/tcp" in item for item in diff["new_services"])
    assert second.json()["alerts_created"] >= 1
    db = get_session_factory()()
    try:
        assert db.query(Alert).filter(Alert.rule_id == "B002_BASELINE_NEW_PORT").count() >= 1
    finally:
        db.close()

    bad_iface = client.post("/api/v1/blueteam/capture", json={"interface": "nope0"}, headers=auth_headers)
    assert bad_iface.status_code == 422
    bad_filter = client.post("/api/v1/blueteam/capture", json={"interface": _interfaces()[0], "capture_filter": "rm -rf"}, headers=auth_headers)
    assert bad_filter.status_code == 422

    capture = client.post("/api/v1/blueteam/capture", json={"interface": _interfaces()[0], "capture_filter": "arp", "count": 5, "duration": 2}, headers=auth_headers)
    assert capture.status_code == 200, capture.text
    # tshark is either really usable or honestly reported unavailable (never faked)
    assert capture.json()["status"] in {"ok", "unavailable", "error"}
    if capture.json()["status"] != "ok":
        assert capture.json()["error"]

    lynis = client.post("/api/v1/blueteam/lynis", headers=auth_headers)
    assert lynis.status_code == 200, lynis.text
    assert lynis.json()["status"] in {"ok", "unavailable", "error"}


# ── Phase 4 ──

def test_purple_metrics_computed_from_real_records(client, auth_headers):
    from backend.database.models import SecurityIncident

    db = get_session_factory()()
    try:
        host = Host(ip="10.98.98.98", status="up", first_seen=datetime.now(timezone.utc) - timedelta(hours=3))
        db.add(host)
        db.commit()
        db.refresh(host)
        detected = AttackPath(host_id=host.id, title="Détectable", technique="T1190 (Exploit Public-Facing Application)", detection_expected="Alerte web", purple_result="detected")
        missed = AttackPath(host_id=host.id, title="Manqué", technique="T1566 (Phishing)", detection_expected="Alerte phishing", purple_result="missed")
        db.add_all([detected, missed])
        db.commit()
        db.refresh(detected)
        db.add(Alert(host_id=host.id, rule_id="D008_NEW_SERVICE", title="Alerte test métrique", description="après hypothèse", severity="medium", category="topology"))
        db.add(Alert(host_id=host.id, rule_id="TEST_FP", title="Faux positif", description="marqué FP", severity="low", category="test", status="false_positive"))
        incident = SecurityIncident(
            title="Incident métrique",
            description="test",
            severity="medium",
            status="resolved",
            timeline=[
                {"at": datetime.now(timezone.utc).isoformat(), "actor": "admin", "action": "created", "note": ""},
                {"at": datetime.now(timezone.utc).isoformat(), "actor": "admin", "action": "status:investigating->resolved", "note": ""},
            ],
        )
        db.add(incident)
        db.commit()
    finally:
        db.close()

    res = client.get("/api/v1/purple/metrics", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    detection = body["detection"]
    assert detection["paths_total"] >= 2
    assert detection["coverage_pct"] is not None and 0 <= detection["coverage_pct"] <= 100
    assert "T1566" in detection["gaps"]
    techniques = {t["technique"]: t for t in detection["techniques"]}
    assert techniques["T1190"]["detected"] >= 1
    assert techniques["T1566"]["missed"] >= 1
    assert body["timing"]["mttd_seconds"] is not None and body["timing"]["mttd_seconds"] >= 0
    assert body["timing"]["mttr_seconds"] is not None and body["timing"]["mttr_seconds"] >= 0
    quality = body["quality"]
    assert quality["alerts_total"] >= 2
    assert quality["false_positive_rate_alerts_pct"] is not None
    assert 0 <= quality["false_positive_rate_alerts_pct"] <= 100
    assert quality["alert_accuracy_pct"] == round(100 - quality["false_positive_rate_alerts_pct"], 1)


def test_campaign_lifecycle_with_human_approval(client, auth_headers):
    import time

    denied = client.post("/api/v1/campaigns", json={"name": "Hors périmètre", "target": "203.0.113.5", "level": "R1"}, headers=auth_headers)
    assert denied.status_code == 403, denied.text
    refused = client.post("/api/v1/campaigns", json={"name": "Exploit", "target": "127.0.0.1", "level": "R3"}, headers=auth_headers)
    assert refused.status_code == 422, refused.text

    created = client.post(
        "/api/v1/campaigns",
        json={
            "name": "Recon loopback",
            "objective": "Inventaire local de test",
            "target": "127.0.0.1",
            "level": "R1",
            "allowed_tools": ["local_arp_table", "local_tcp_probe"],
            "risk_level": "low",
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    campaign_id = created.json()["id"]
    assert created.json()["approval_status"] == "pending"
    assert created.json()["execution_status"] == "draft"

    # Execution is impossible before a human approval.
    not_approved = client.post(f"/api/v1/campaigns/{campaign_id}/start", headers=auth_headers)
    assert not_approved.status_code == 403, not_approved.text

    submitted = client.post(f"/api/v1/campaigns/{campaign_id}/submit", headers=auth_headers)
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["action_type"] == "redteam_campaign"

    decided = client.post(
        f"/api/v1/campaigns/{campaign_id}/decision",
        json={"decision": "approve", "justification": "Campagne de test bornée"},
        headers=auth_headers,
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["approval_status"] == "approved"

    started = client.post(f"/api/v1/campaigns/{campaign_id}/start", headers=auth_headers)
    assert started.status_code == 200, started.text
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if not client.get("/api/v1/campaigns/status", headers=auth_headers).json()["running"]:
            break
        time.sleep(0.5)
    detail = client.get(f"/api/v1/campaigns/{campaign_id}", headers=auth_headers).json()
    assert detail["execution_status"] in {"completed", "stopped"}, detail
    assert detail["start_time"] and detail["end_time"]
    assert "scan" in detail["results"]

    report = client.post(f"/api/v1/campaigns/{campaign_id}/report", headers=auth_headers)
    assert report.status_code == 200, report.text
    assert report.json()["report_id"]
    detail = client.get(f"/api/v1/campaigns/{campaign_id}", headers=auth_headers).json()
    assert detail["report_id"] == report.json()["report_id"]


def test_high_risk_campaign_cannot_be_self_approved(client, auth_headers):
    created = client.post(
        "/api/v1/campaigns",
        json={"name": "Risque élevé", "target": "127.0.0.1", "level": "R1", "risk_level": "high"},
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    campaign_id = created.json()["id"]
    assert client.post(f"/api/v1/campaigns/{campaign_id}/submit", headers=auth_headers).status_code == 200
    denied = client.post(
        f"/api/v1/campaigns/{campaign_id}/decision",
        json={"decision": "approve", "justification": "Auto-approbation interdite"},
        headers=auth_headers,
    )
    assert denied.status_code == 403, denied.text


def test_purple_team_maps_detected_and_missed(client, auth_headers):
    db = get_session_factory()()
    try:
        quiet = Host(ip="10.99.99.99", status="up", first_seen=datetime.now(timezone.utc) - timedelta(hours=2))
        db.add(quiet)
        db.commit()
        db.refresh(quiet)
        loud_id = _loopback_host()
        missed = AttackPath(host_id=quiet.id, title="Hypothèse sans détection", technique="T1190", detection_expected="Aucune règle correspondante")
        detected = AttackPath(host_id=loud_id, title="Hypothèse avec détection", technique="T1021.002", detection_expected="Alerte de service")
        db.add_all([missed, detected])
        db.commit()
        db.refresh(missed)
        db.refresh(detected)
        db.add(Alert(host_id=loud_id, rule_id="D008_NEW_SERVICE", title="[D008] Nouveau service exposé", description="Test purple", severity="medium", category="topology"))
        db.commit()
        missed_id, detected_id = missed.id, detected.id
    finally:
        db.close()

    res = client.post("/api/v1/purple/evaluate", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    rows = {r["path_id"]: r for r in body["rows"]}
    assert rows[missed_id]["result"] == "missed", rows[missed_id]
    assert rows[detected_id]["result"] == "detected", rows[detected_id]
    assert rows[detected_id]["technique"] == "T1021.002"
    assert rows[detected_id]["technique_name"] == "SMB/Windows Admin Shares"
    assert rows[detected_id]["technique_tactic"] == "Lateral Movement"
    assert body["summary"]["total"] >= 2
