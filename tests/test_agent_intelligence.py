"""AI-4: multi-agent mission aggregation, conflicts and failure recovery."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import MissionTask
from backend.orchestration.task_manager import task_manager


def _wait_runner(client, auth_headers, timeout: float = 90.0) -> None:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not client.get("/api/v1/missions/runner-status", headers=auth_headers).json()["running"]:
            return
        time.sleep(0.4)
    raise AssertionError("mission runner did not finish")


def test_aggregate_real_mission_results(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    _wait_runner(client, auth_headers)

    res = client.get(f"/api/v1/missions/{created['id']}/intelligence", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["mission_id"] == created["id"]
    assert body["tasks_total"] >= 1
    assert body["completed"] >= 1
    assert body["verification"]["has_results"] is True
    assert "NetworkDiscoveryAgent" in body["agents"]
    assert body["conflicts"] == []  # one agent, no contradictory metric
    assert isinstance(body["metrics"], dict)
    assert body["recovery"] == []


def test_tools_used_and_unavailable_are_reported(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    _wait_runner(client, auth_headers)

    body = client.get(f"/api/v1/missions/{created['id']}/intelligence", headers=auth_headers).json()
    tools = body["tools"]
    assert "local_arp_table" in tools["used"]  # always runs (builtin)
    assert isinstance(tools["unavailable"], list)
    for entry in tools["unavailable"]:
        assert entry["reason"]
        assert isinstance(entry["alternatives"], list)
        assert entry["tool"] not in tools["used"]


def test_conflicts_are_detected_not_resolved(client, auth_headers):
    db = get_session_factory()()
    try:
        mission = task_manager.create_mission(db, objective="conflit de test", owner="tester")
        from backend.contracts import AgentTask as Contract

        rows = task_manager.add_tasks(
            db,
            mission,
            [
                Contract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="discover"),
                Contract(mission_id=mission.id, agent_id="NetworkScannerAgent", task_type="scan"),
            ],
        )
        for row, value in zip(rows, (3, 5)):
            row.status = "COMPLETED"
            row.result = {"data": {"hosts": value}}
        db.commit()
        mission_id = mission.id
    finally:
        db.close()

    body = client.get(f"/api/v1/missions/{mission_id}/intelligence", headers=auth_headers).json()
    assert body["conflicts"]
    conflict = body["conflicts"][0]
    assert conflict["metric"] == "hosts"
    assert {str(v["value"]) for v in conflict["values"]} == {"3", "5"}
    assert "réconcilier" in conflict["explanation"]
    assert body["metrics"]["hosts"] == [3, 5]


def test_failure_recovery_hints(client, auth_headers):
    db = get_session_factory()()
    try:
        mission = task_manager.create_mission(db, objective="échec de test", owner="tester")
        from backend.contracts import AgentTask as Contract

        rows = task_manager.add_tasks(db, mission, [Contract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="discover")])
        row = rows[0]
        row.status = "FAILED"
        row.attempts = 1
        row.max_attempts = 2
        row.error = "timeout simulé"
        db.commit()
        mission_id = mission.id
    finally:
        db.close()

    body = client.get(f"/api/v1/missions/{mission_id}/intelligence", headers=auth_headers).json()
    assert body["verification"]["any_failed"] is True
    recovery = body["recovery"][0]
    assert recovery["retry_eligible"] is True
    assert recovery["attempts"] == 1 and recovery["max_attempts"] == 2
    assert "re-planifier" in recovery["action"]

    db = get_session_factory()()
    try:
        row = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).first()
        row.attempts = 2
        db.commit()
    finally:
        db.close()
    exhausted = client.get(f"/api/v1/missions/{mission_id}/intelligence", headers=auth_headers).json()["recovery"][0]
    assert exhausted["retry_eligible"] is False
    assert "humaine" in exhausted["action"]


def test_unknown_mission(client, auth_headers):
    assert client.get("/api/v1/missions/doesnotexist/intelligence", headers=auth_headers).status_code == 404
