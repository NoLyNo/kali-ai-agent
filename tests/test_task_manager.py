"""Phase 2 of the orchestration plan: missions, dependencies, retries, checkpoints, events, router."""

from __future__ import annotations

import pytest
from pydantic import ValidationError as PydanticValidationError

from backend.contracts import AgentTask as AgentTaskContract
from backend.contracts import MissionStatus
from backend.core.errors import ValidationError
from backend.database.base import get_session_factory
from backend.orchestration.agent_router import agent_catalog, route
from backend.orchestration.events import history, publish
from backend.orchestration.task_manager import task_manager


def test_agent_router_catalog_and_routing():
    catalog = agent_catalog()
    assert len(catalog) == 14
    assert {c["domain"] for c in catalog} >= {"red", "blue", "netadmin"}
    scan = route("scan")
    assert scan and scan[0]["agent_id"] == "NetworkScannerAgent"
    evaluate = route("evaluate", domain="blue")
    assert evaluate and evaluate[0]["agent_id"] == "ThreatDetectionAgent"
    assert route("does_not_exist") == []
    assert route("scan", domain="bogus") == []


def test_mission_lifecycle_dependencies_and_retries():
    db = get_session_factory()()
    try:
        mission = task_manager.create_mission(db, objective="Audit de test", scope="127.0.0.1", owner="tester", plan={"steps": 3})
        task_manager.transition_mission(db, mission, MissionStatus.PLANNING)

        t1 = AgentTaskContract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="discover", input={"target": "127.0.0.1"}, priority=5)
        t2 = AgentTaskContract(mission_id=mission.id, agent_id="VulnerabilityAnalysisAgent", task_type="correlate", input={"depends_on": [t1.task_id]}, priority=7)
        t3 = AgentTaskContract(mission_id=mission.id, agent_id="ThreatDetectionAgent", task_type="evaluate", input={"depends_on": [t2.task_id]}, priority=6)
        rows = task_manager.add_tasks(db, mission, [t1, t2, t3])
        assert len(rows) == 3

        # Only t1 is ready: t2/t3 depend on incomplete tasks.
        ready = task_manager.ready_tasks(db, mission.id)
        assert [r.id for r in ready] == [t1.task_id]

        task_manager.transition_mission(db, mission, MissionStatus.READY)
        task_manager.transition_mission(db, mission, MissionStatus.RUNNING)
        first = task_manager.start_task(db, ready[0])
        assert first.attempts == 1
        task_manager.complete_task(db, first, {"hosts": 1})

        ready = task_manager.ready_tasks(db, mission.id)
        assert [r.id for r in ready] == [t2.task_id]

        second = task_manager.start_task(db, ready[0])
        second = task_manager.fail_task(db, second, "timeout simulé")
        assert second.status == "READY"  # retry eligible (attempts < max_attempts)
        second = task_manager.start_task(db, second)
        second = task_manager.fail_task(db, second, "deuxième échec")
        assert second.status == "FAILED"  # max attempts reached

        summary = task_manager.mission_summary(db, mission.id)
        assert summary["tasks_by_status"]["COMPLETED"] == 1
        assert summary["tasks_by_status"]["FAILED"] == 1
        assert summary["tasks_by_status"]["PENDING"] == 1

        with pytest.raises(ValidationError):
            task_manager.complete_task(db, second, {})
        with pytest.raises(ValidationError):
            task_manager.transition_mission(db, mission, MissionStatus.COMPLETED)
    finally:
        db.close()


def test_task_validation_refuses_unknown_agent_and_bad_dependency():
    db = get_session_factory()()
    try:
        mission = task_manager.create_mission(db, objective="Validation", owner="tester")
        with pytest.raises(ValidationError):
            task_manager.add_tasks(db, mission, [AgentTaskContract(mission_id=mission.id, agent_id="FakeAgent", task_type="discover")])
        with pytest.raises(ValidationError):
            task_manager.add_tasks(db, mission, [AgentTaskContract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="backup")])
        with pytest.raises(ValidationError):
            task_manager.add_tasks(db, mission, [AgentTaskContract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="discover", input={"depends_on": ["missing"]})])
    finally:
        db.close()


def test_checkpoints_allow_resume_and_events_are_recorded():
    from backend.contracts.messages import AgentEvent

    db = get_session_factory()()
    try:
        mission = task_manager.create_mission(db, objective="Reprise", owner="tester")
        task = AgentTaskContract(mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_type="discover")
        rows = task_manager.add_tasks(db, mission, [task])
        task_manager.checkpoint(db, mission, {"step": "custom"}, task_id=rows[0].id)

        # Simulate a backend restart: a NEW session reads the persisted state.
        db2 = get_session_factory()()
        try:
            state = task_manager.resume_state(db2, mission.id)
            assert state["pending"] == [task.task_id]
            assert state["completed"] == []
            assert state["last_checkpoint"] is not None
            # Order-insensitive: the custom checkpoint must be persisted for this mission.
            from backend.database.models import MissionCheckpoint

            checkpoints = db2.query(MissionCheckpoint).filter(MissionCheckpoint.mission_id == mission.id).all()
            assert any((c.state or {}).get("step") == "custom" for c in checkpoints)
        finally:
            db2.close()

        message = publish(db, AgentEvent.TASK_CREATED, mission_id=mission.id, agent_id="NetworkDiscoveryAgent", task_id=task.task_id, payload={"target": "127.0.0.1"})
        assert message.message_id
        entries = history(db, mission.id)
        assert entries and entries[0]["event"] == "TASK_CREATED"
        with pytest.raises(PydanticValidationError):
            publish(db, AgentEvent.TASK_ASSIGNED, mission_id=mission.id, agent_id="NetworkDiscoveryAgent", payload={"command": "id"})

        task_manager.cancel_mission(db, mission, actor="tester")
        db.refresh(mission)
        assert mission.status == "CANCELLED"
        from backend.database.models import MissionTask

        assert db.get(MissionTask, rows[0].id).status == "CANCELLED"
    finally:
        db.close()
