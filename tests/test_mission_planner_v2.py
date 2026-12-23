"""Kali modules Phase 4: MissionPlan contracts, resource estimate and REAL dry run."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import Mission
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_plan_preview_creates_nothing(client, auth_headers):
    db = get_session_factory()()
    try:
        before = db.query(Mission).count()
    finally:
        db.close()

    res = client.post("/api/v1/missions/plan", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    plan = body["plan"]
    assert plan["status"] == "draft"
    assert plan["execution_steps"]
    step = plan["execution_steps"][0]
    assert step["agent_id"] == "NetworkDiscoveryAgent"
    assert step["action"] == "discover"
    assert step["tool_id"] == "local_arp_table"
    assert plan["resource_estimate"]["ram_mb"] > 0
    assert plan["resource_estimate"]["assumptions"]
    assert "aucune mission" in body["note"].lower()

    db = get_session_factory()()
    try:
        assert db.query(Mission).count() == before  # preview only
    finally:
        db.close()


def test_mission_plan_is_stored_and_retrievable(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    plan = client.get(f"/api/v1/missions/{created['id']}/plan", headers=auth_headers)
    assert plan.status_code == 200, plan.text
    body = plan.json()
    assert body["mission_id"] == created["id"]
    assert body["execution_steps"]
    assert body["dependencies"]


def test_dry_run_is_simulated_and_launches_nothing(client, auth_headers):
    from backend.database.models import Task

    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    db = get_session_factory()()
    try:
        tasks_before = db.query(Task).count()
    finally:
        db.close()

    res = client.post(f"/api/v1/missions/{created['id']}/dry-run", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "SIMULATED"
    assert body["executed"] is False
    assert body["would_execute"] is True, body
    assert all(step["simulated"] for step in body["steps"])
    assert any(check["check"] == "arguments" for step in body["steps"] for check in step["checks"])
    assert "aucun outil" in body["note"].lower()

    db = get_session_factory()()
    try:
        assert db.query(Task).count() == tasks_before  # nothing executed
    finally:
        db.close()


def test_dry_run_reports_blocking_issues(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    db = get_session_factory()()
    try:
        mission = db.get(Mission, created["id"])
        stored = dict(mission.plan)
        plan = dict(stored["mission_plan"])
        steps = [dict(s) for s in plan["execution_steps"]]
        steps[0]["depends_on"] = ["unknown-step"]
        plan["execution_steps"] = steps
        stored["mission_plan"] = plan
        mission.plan = stored
        db.commit()
    finally:
        db.close()

    body = client.post(f"/api/v1/missions/{created['id']}/dry-run", headers=auth_headers).json()
    assert body["would_execute"] is False
    assert any("dépendance inconnue" in item for item in body["blocking"])


def test_approve_and_reject_missions(client, auth_headers):
    approved = client.post("/api/v1/missions", json={"objective": "investigation d'incident réseau"}, headers=auth_headers).json()
    assert approved["status"] == "WAITING_APPROVAL"

    create_user("viewer_mplan", "viewer")
    viewer = _auth(client, "viewer_mplan", "ViewerPassword123!")
    assert client.post(f"/api/v1/missions/{approved['id']}/approve", headers=viewer).status_code == 403

    ok = client.post(f"/api/v1/missions/{approved['id']}/approve", headers=auth_headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "READY"
    assert client.post(f"/api/v1/missions/{approved['id']}/approve", headers=auth_headers).status_code == 409

    to_reject = client.post("/api/v1/missions", json={"objective": "investigation d'incident réseau"}, headers=auth_headers).json()
    rejected = client.post(f"/api/v1/missions/{to_reject['id']}/reject", headers=auth_headers)
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["status"] == "CANCELLED"
