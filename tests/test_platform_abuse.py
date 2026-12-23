"""Phase 10: cross-cutting security tests (abuse resistance, not feature tests)."""

from __future__ import annotations

import pytest

from backend.database.base import get_session_factory
from tests.helpers import create_user

PROTECTED_ENDPOINTS = [
    ("GET", "/api/v1/missions"),
    ("GET", "/api/v1/campaigns"),
    ("GET", "/api/v1/soc/incidents"),
    ("GET", "/api/v1/tools/catalog"),
    ("GET", "/api/v1/backups"),
    ("GET", "/api/v1/platform/security-audit"),
    ("GET", "/api/v1/resources/status"),
    ("GET", "/api/v1/dashboard/operations"),
    ("GET", "/api/v1/discovery/devices"),
    ("GET", "/api/v1/discovery/jobs"),
    ("GET", "/api/v1/sbom"),
    ("GET", "/api/v1/security-posture/current"),
    ("GET", "/api/v1/attack-paths"),
    ("GET", "/api/v1/patches"),
    ("GET", "/api/v1/remediation/plans"),
    ("GET", "/api/v1/equipment/credentials"),
    ("GET", "/api/v1/kali-tools"),
    ("GET", "/api/v1/assistant/router/status"),
    ("GET", "/api/v1/assistant/intents"),
    ("GET", "/api/v1/assistant/evaluation/runs"),
    ("GET", "/api/v1/assistant/learning/proposals"),
    ("GET", "/api/v1/privileges/status"),
    ("GET", "/api/v1/privileges/history"),
    ("GET", "/api/v1/sbom"),
]


@pytest.mark.parametrize("method,path", PROTECTED_ENDPOINTS)
def test_unauthenticated_access_is_refused(client, method: str, path: str):
    resp = client.request(method, path)
    assert resp.status_code == 401, (path, resp.status_code)


def test_viewer_cannot_perform_sensitive_actions(client):
    create_user("viewer_abuse", "viewer")
    login = client.post("/api/v1/auth/login", json={"username": "viewer_abuse", "password": "ViewerPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=headers).status_code == 403
    assert client.post("/api/v1/campaigns", json={"name": "test refus", "target": "127.0.0.1"}, headers=headers).status_code == 403
    assert client.post(
        "/api/v1/soc/logs/ingest",
        files={"file": ("a.log", "Dec 22 10:00:01 kali sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2\n")},
        headers=headers,
    ).status_code == 403
    assert client.patch("/api/v1/tools/nmap/enabled", json={"enabled": False}, headers=headers).status_code == 403
    # Read-only access still works.
    assert client.get("/api/v1/tools/catalog", headers=headers).status_code == 200


def test_tampered_jwt_is_refused(client, admin_token):
    tampered = admin_token[:-4] + ("aaaa" if admin_token[-4:] != "aaaa" else "bbbb")
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered}"})
    assert resp.status_code == 401


def test_sql_injection_is_harmless_on_hunt(client, auth_headers):
    payload = "' OR 1=1; DROP TABLE security_events; --"
    resp = client.get(f"/api/v1/soc/hunt?q={payload}", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["counts"]["events"] == 0  # parameterized LIKE: no injection, no match
    # Table still exists and the API keeps working.
    assert client.get("/api/v1/soc/events", headers=auth_headers).status_code == 200


def test_report_download_rejects_path_outside_reports_dir(client, auth_headers, tmp_path):
    from backend.database.models import Report

    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-serve", encoding="utf-8")
    db = get_session_factory()()
    try:
        report = Report(title="Traversal", report_type="audit", format="html", file_path=str(outside), generated_by="tester")
        db.add(report)
        db.commit()
        db.refresh(report)
        report_id = report.id
    finally:
        db.close()
    resp = client.get(f"/api/v1/reports/{report_id}/download", headers=auth_headers)
    assert resp.status_code == 403, resp.text


def test_oversized_log_upload_is_refused(client, auth_headers):
    big = b"Dec 22 10:00:01 kali CRON[1]: (root) CMD (true)\n" * 130_000  # > 5 MB
    assert len(big) > 5 * 1024 * 1024
    resp = client.post("/api/v1/soc/logs/ingest", files={"file": ("big.log", big)}, headers=auth_headers)
    assert resp.status_code == 422, resp.status_code


def test_hot_query_indexes_are_used(client, auth_headers):
    """Optimization proof: SQLite really uses the indexes on hot lookups."""
    import sqlite3

    from backend.core.config import get_settings

    url = get_settings().database_url
    assert url.startswith("sqlite:///")
    con = sqlite3.connect(url.removeprefix("sqlite:///"))
    try:
        for table, column in (
            ("alerts", "host_id"),
            ("security_events", "event_type"),
            ("findings", "host_id"),
            ("monitor_samples", "host_id"),
            ("config_backups", "host_id"),
        ):
            plan = " ".join(str(row[-1]) for row in con.execute(f"EXPLAIN QUERY PLAN SELECT * FROM {table} WHERE {column} = 'x'"))
            assert "USING INDEX" in plan.upper(), (table, column, plan)
    finally:
        con.close()


def test_bootstrap_password_policy_is_enforced_at_startup():
    from backend.core.config import get_settings

    settings = get_settings()
    assert len(settings.bootstrap_admin_password or "") >= 12 or not settings.bootstrap_admin_password
