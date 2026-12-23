"""Kali modules Phase 6: scheduler queue, dependencies, pause/resume, recovery."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.automation.scheduler import automation_scheduler
from backend.database.base import get_session_factory
from backend.database.models import ScheduledJob


def _stop_background_scheduler():
    was_running = automation_scheduler.running
    automation_scheduler.stop()
    return was_running


def _create(client, auth_headers, **overrides):
    body = {"name": "job-test", "action_type": "detection", "interval_minutes": 30, **overrides}
    return client.post("/api/v1/automation/jobs", json=body, headers=auth_headers)


def test_duplicate_enabled_job_is_refused(client, auth_headers):
    was_running = _stop_background_scheduler()
    try:
        first = _create(client, auth_headers, name="Doublon A", action_type="platform_audit")
        assert first.status_code == 201, first.text
        duplicate = _create(client, auth_headers, name="Doublon B", action_type="platform_audit")
        assert duplicate.status_code == 409, duplicate.text
        assert duplicate.json()["detail"]["context"]["job_id"] == first.json()["id"]
        client.delete(f"/api/v1/automation/jobs/{first.json()['id']}", headers=auth_headers)
    finally:
        if was_running:
            automation_scheduler.start()


def test_dependencies_and_priorities(client, auth_headers):
    was_running = _stop_background_scheduler()
    try:
        a = _create(client, auth_headers, name="Dépendance A", action_type="detection", priority="HIGH")
        assert a.status_code == 201, a.text
        b = _create(client, auth_headers, name="Dépendance B", action_type="baseline", priority="CRITICAL", depends_on=[a.json()["id"]])
        assert b.status_code == 201, b.text
        missing = _create(client, auth_headers, name="Dépendance X", action_type="platform_audit", depends_on=["doesnotexist"])
        assert missing.status_code == 404

        # B has a higher priority but its dependency A is not satisfied yet.
        automation_scheduler.run_due_once()
        db = get_session_factory()()
        try:
            job_a = db.get(ScheduledJob, a.json()["id"])
            job_b = db.get(ScheduledJob, b.json()["id"])
            assert job_b.last_status == "blocked"
            assert "non satisfaite" in job_b.last_error
            assert job_a.last_status == "ok"
        finally:
            db.close()

        # Now A succeeded: force B due again and run.
        db = get_session_factory()()
        try:
            job_b = db.get(ScheduledJob, b.json()["id"])
            job_b.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.commit()
        finally:
            db.close()
        automation_scheduler.run_due_once()
        db = get_session_factory()()
        try:
            assert db.get(ScheduledJob, b.json()["id"]).last_status == "ok"
        finally:
            db.close()
    finally:
        if was_running:
            automation_scheduler.start()


def test_pause_resume_cancel(client, auth_headers):
    was_running = _stop_background_scheduler()
    try:
        job = _create(client, auth_headers, name="Pause test", action_type="platform_audit").json()
        paused = client.post(f"/api/v1/automation/jobs/{job['id']}/pause", headers=auth_headers)
        assert paused.status_code == 200 and paused.json()["paused"] is True

        automation_scheduler.run_due_once()
        db = get_session_factory()()
        try:
            assert db.get(ScheduledJob, job["id"]).runs_count == 0
        finally:
            db.close()

        resumed = client.post(f"/api/v1/automation/jobs/{job['id']}/resume", headers=auth_headers)
        assert resumed.status_code == 200 and resumed.json()["paused"] is False
        automation_scheduler.run_due_once()
        db = get_session_factory()()
        try:
            assert db.get(ScheduledJob, job["id"]).runs_count == 1
        finally:
            db.close()

        cancelled = client.post(f"/api/v1/automation/jobs/{job['id']}/cancel", headers=auth_headers)
        assert cancelled.status_code == 200
        assert cancelled.json()["enabled"] is False
        assert cancelled.json()["status"] == "cancelled"
    finally:
        if was_running:
            automation_scheduler.start()


def test_interrupted_jobs_are_paused_not_resumed(client, auth_headers):
    db = get_session_factory()()
    try:
        job = ScheduledJob(name="Interrompu", action_type="detection", interval_minutes=30, enabled=True, last_status="running", created_by="test")
        db.add(job)
        db.commit()
        db.refresh(job)
        job_id = job.id
    finally:
        db.close()

    result = automation_scheduler.recover_interrupted_jobs()
    assert result["recovered"] >= 1
    assert job_id in result["job_ids"]

    db = get_session_factory()()
    try:
        recovered = db.get(ScheduledJob, job_id)
        assert recovered.paused is True
        assert recovered.last_status == "interrupted"
        assert "revalidation" in recovered.last_error
        db.delete(recovered)
        db.commit()
    finally:
        db.close()


def test_scheduled_mission_status_requires_revalidation():
    from backend.contracts.missions import MissionStatus, assert_transition, can_transition

    assert can_transition(MissionStatus.READY, MissionStatus.SCHEDULED)
    assert can_transition(MissionStatus.SCHEDULED, MissionStatus.READY)
    assert can_transition(MissionStatus.SCHEDULED, MissionStatus.CANCELLED)
    # A scheduled mission can never jump straight to RUNNING.
    assert not can_transition(MissionStatus.SCHEDULED, MissionStatus.RUNNING)
    assert assert_transition(MissionStatus.SCHEDULED, MissionStatus.READY) == MissionStatus.READY
