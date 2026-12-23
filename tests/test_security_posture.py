"""Security Intelligence: posture scoring honesty, history and RBAC."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import CVE, Finding
from backend.network.topology import upsert_host
from tests.helpers import create_user

INDICATORS = {"vulnerability", "configuration", "exposure", "patch", "access", "monitoring"}


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_evaluate_reports_honest_scores_and_coverage(client, auth_headers):
    res = client.post("/api/v1/security-posture/evaluate", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body["sub_scores"]) == INDICATORS
    for name, indicator in body["sub_scores"].items():
        assert indicator["score"] is None or 0 <= indicator["score"] <= 100, name
        assert indicator["reason"], name
    # Patch management is not implemented: it must be null, never 0.
    assert body["sub_scores"]["patch"]["score"] is None
    assert "patch" in body["coverage"]["not_evaluated"]
    assert body["global_score"] is None or 0 <= body["global_score"] <= 100
    assert body["coverage"]["collected_at"]


def test_current_and_history(client, auth_headers):
    first = client.post("/api/v1/security-posture/evaluate", headers=auth_headers).json()
    second = client.post("/api/v1/security-posture/evaluate", headers=auth_headers).json()
    current = client.get("/api/v1/security-posture/current", headers=auth_headers).json()
    assert current["snapshot_id"] == second["snapshot_id"]
    history = client.get("/api/v1/security-posture/history", headers=auth_headers).json()
    ids = [h["snapshot_id"] for h in history["history"]]
    assert first["snapshot_id"] in ids and second["snapshot_id"] in ids
    assert ids.index(first["snapshot_id"]) < ids.index(second["snapshot_id"])
    assert "evolution" in history


def test_score_improves_when_a_finding_is_dismissed(client, auth_headers):
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        if db.get(CVE, "CVE-2099-7100") is None:
            db.add(CVE(cve_id="CVE-2099-7100", description="Posture test", cvss_score=9.5, source="offline_import"))
        db.commit()
        finding = Finding(host_id=host.id, cve_id="CVE-2099-7100", title="Posture critical finding", severity="critical", cvss_score=9.5, status="potential", evidence={"confidence": 0.5})
        db.add(finding)
        db.commit()
        db.refresh(finding)
        finding_id = finding.id
    finally:
        db.close()

    before = client.post("/api/v1/security-posture/evaluate", headers=auth_headers).json()["sub_scores"]["vulnerability"]["score"]
    assert before is not None  # a CVE base and a host exist now

    db = get_session_factory()()
    try:
        db.get(Finding, finding_id).status = "false_positive"
        db.commit()
    finally:
        db.close()

    after = client.post("/api/v1/security-posture/evaluate", headers=auth_headers).json()["sub_scores"]["vulnerability"]["score"]
    assert after is not None
    assert after >= before


def test_posture_rbac(client):
    create_user("viewer_posture", "viewer")
    headers = _auth(client, "viewer_posture", "ViewerPassword123!")
    assert client.get("/api/v1/security-posture/current", headers=headers).status_code == 200
    assert client.post("/api/v1/security-posture/evaluate", headers=headers).status_code == 403
