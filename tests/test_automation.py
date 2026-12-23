"""Phase 10: Automation Center - scheduled jobs, dry-run, controlled execution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.database.base import get_session_factory
from backend.database.models import ScheduledJob


def test_automation_job_lifecycle(client, auth_headers):
    actions = client.get("/api/v1/automation/actions", headers=auth_headers).json()
    assert "discovery" in {a["key"] for a in actions["actions"]}

    missing_target = client.post("/api/v1/automation/jobs", json={"name": "sans cible", "action_type": "discovery"}, headers=auth_headers)
    assert missing_target.status_code == 422
    forbidden_action = client.post("/api/v1/automation/jobs", json={"name": "restauration", "action_type": "restore"}, headers=auth_headers)
    assert forbidden_action.status_code == 422
    out_of_scope = client.post("/api/v1/automation/jobs", json={"name": "hors scope", "action_type": "discovery", "target": "203.0.113.9"}, headers=auth_headers)
    assert out_of_scope.status_code == 403

    created = client.post(
        "/api/v1/automation/jobs",
        json={"name": "Découverte loopback", "action_type": "discovery", "target": "127.0.0.1", "interval_minutes": 30},
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    job_id = created.json()["id"]

    dry = client.post(f"/api/v1/automation/jobs/{job_id}/dry-run", headers=auth_headers)
    assert dry.status_code == 200, dry.text
    assert dry.json()["dry_run"] is True
    assert dry.json()["would_execute"] is True

    ran = client.post(f"/api/v1/automation/jobs/{job_id}/run", headers=auth_headers)
    assert ran.status_code == 200, ran.text
    assert ran.json()["status"] == "ok"
    assert ran.json()["runs_count"] == 1

    jobs = client.get("/api/v1/automation/jobs", headers=auth_headers).json()
    job = next(j for j in jobs if j["id"] == job_id)
    assert job["last_status"] == "ok"
    assert job["next_run_at"]

    patched = client.patch(f"/api/v1/automation/jobs/{job_id}", json={"enabled": False}, headers=auth_headers)
    assert patched.json()["enabled"] is False
    refused = client.post(f"/api/v1/automation/jobs/{job_id}/run", headers=auth_headers)
    assert refused.status_code == 409

    assert client.delete(f"/api/v1/automation/jobs/{job_id}", headers=auth_headers).status_code == 204
    status = client.get("/api/v1/automation/status", headers=auth_headers).json()
    assert status["running"] is True  # scheduler started by the app lifespan


def test_scheduler_runs_due_jobs_deterministically(client, auth_headers):
    from backend.automation.scheduler import automation_scheduler

    db = get_session_factory()()
    try:
        job = ScheduledJob(
            name="Découverte due",
            action_type="discovery",
            target="127.0.0.1",
            interval_minutes=30,
            enabled=True,
            next_run_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            created_by="test",
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        job_id = job.id
    finally:
        db.close()

    executed = automation_scheduler.run_due_once()
    assert isinstance(executed, list)

    db = get_session_factory()()
    try:
        job = db.get(ScheduledJob, job_id)
        assert job is not None
        assert job.runs_count >= 1
        assert job.last_status == "ok"
        db.delete(job)
        db.commit()
    finally:
        db.close()


def test_automation_requires_privileges(client, auth_headers):
    from tests.helpers import create_user

    create_user("viewer_auto", "viewer")
    login = client.post("/api/v1/auth/login", json={"username": "viewer_auto", "password": "ViewerPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    denied = client.post("/api/v1/automation/jobs", json={"name": "refus", "action_type": "detection"}, headers=headers)
    assert denied.status_code == 403
    assert client.get("/api/v1/automation/jobs", headers=headers).status_code == 200
