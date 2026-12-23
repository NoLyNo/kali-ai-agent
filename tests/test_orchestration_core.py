"""Phase 3 of the orchestration plan: analyzer, planner, engine selector, central orchestrator API."""

from __future__ import annotations

import pytest

from backend.database.base import get_session_factory
from backend.orchestration.analyzer import analyze_request
from backend.orchestration.engine_selector import langgraph_available, select_engine
from backend.orchestration.planner import build_plan


def _analyze(objective: str, target: str | None = None):
    db = get_session_factory()()
    try:
        return analyze_request(db, objective, target)
    finally:
        db.close()


def test_request_analyzer_is_deterministic_and_checks_scope():
    analysis = _analyze("audit réseau complet de 127.0.0.1")
    assert analysis.intent == "network_audit"
    assert analysis.target == "127.0.0.1"
    assert analysis.scope_valid is True
    assert analysis.risk_level == "high"  # complete audit = active scanning
    assert "scan" in analysis.required_permissions
    assert analysis.confidence > 0.3

    outside = _analyze("découverte de 203.0.113.7")
    assert outside.scope_valid is False
    assert "périmètre" in outside.scope_reason

    no_target = _analyze("surveillance du réseau")
    assert no_target.intent == "monitoring"
    assert no_target.scope_valid is False
    assert no_target.target is None


def test_planner_builds_dependency_chain():
    analysis = _analyze("audit réseau complet de 127.0.0.1")
    plan = build_plan(analysis, "mission-test")
    assert plan.intent == "network_audit"
    assert len(plan.tasks) == 4
    ids = [t.task_id for t in plan.tasks]
    assert plan.tasks[0].input["depends_on"] == []
    assert plan.tasks[1].input["depends_on"] == [ids[0]]
    assert plan.tasks[2].input["depends_on"] == [ids[1]]
    assert plan.tasks[3].input["depends_on"] == [ids[2]]
    assert plan.tasks[0].input["target"] == "127.0.0.1"
    assert not plan.parallelizable
    assert plan.success_criteria and plan.stop_conditions

    simple = build_plan(_analyze("découverte de 127.0.0.1"), "m2")
    assert len(simple.tasks) == 1

    incident = build_plan(_analyze("investigation d'incident"), "m3")
    assert any(t.agent_id == "IncidentResponseAgent" for t in incident.tasks)
    assert incident.warnings  # missing incident_id is reported, not hidden


def test_coordinators_cover_all_agents(client, auth_headers):
    from backend.orchestration.coordinators import coordinator_catalog, coordinator_for_agent

    catalog = coordinator_catalog()
    assert len(catalog["coordinators"]) == 4
    assert catalog["unassigned_agents"] == []
    assert catalog["agents_covered"] == catalog["agents_total"] == 14
    assert {c["domain"] for c in catalog["coordinators"]} == {"red", "blue", "purple", "netadmin"}

    assert coordinator_for_agent("NetworkScannerAgent").domain == "red"
    assert coordinator_for_agent("ThreatDetectionAgent").domain == "blue"
    assert coordinator_for_agent("AISecurityAdvisor").domain == "purple"  # core attached to Purple
    assert coordinator_for_agent("NetworkDiscoveryAgent").domain == "netadmin"
    assert coordinator_for_agent("Unknown") is None

    api_catalog = client.get("/api/v1/missions/coordinators", headers=auth_headers).json()
    assert len(api_catalog["coordinators"]) == 4


def test_mission_records_implicated_coordinators(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "audit réseau complet de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    domains = {c["domain"] for c in created["coordinators"]}
    assert {"red", "blue", "netadmin"} <= domains, created["coordinators"]


def test_engine_selector_is_traceable():
    simple = build_plan(_analyze("découverte de 127.0.0.1"), "m1")
    engine, reason = select_engine(simple)
    assert engine == "python" and "simple" in reason.lower()

    complex_plan = build_plan(_analyze("audit réseau complet de 127.0.0.1"), "m2")
    engine, reason = select_engine(complex_plan)
    assert engine in {"python", "langgraph"}
    if engine == "python":
        assert "LangGraph" in reason  # honest fallback reason


def test_missions_api_lifecycle(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers)
    assert created.status_code == 201, created.text
    body = created.json()
    mission_id = body["id"]
    assert body["status"] == "READY"
    assert body["engine"] in {"python", "langgraph"}
    assert len(body["tasks"]) == 1
    assert body["analysis"]["intent"] == "discovery"

    listed = client.get("/api/v1/missions", headers=auth_headers).json()
    assert any(m["id"] == mission_id for m in listed)

    detail = client.get(f"/api/v1/missions/{mission_id}", headers=auth_headers).json()
    assert detail["tasks"][0]["status"] == "PENDING"
    assert detail["last_checkpoint"] is not None

    engines = client.get("/api/v1/missions/engines", headers=auth_headers).json()
    assert "langgraph_available" in engines

    cancelled = client.post(f"/api/v1/missions/{mission_id}/cancel", headers=auth_headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"

    outside = client.post("/api/v1/missions", json={"objective": "audit de 203.0.113.7"}, headers=auth_headers)
    assert outside.status_code == 403, outside.text


def _wait_runner(client, auth_headers, timeout: float = 120.0):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = client.get("/api/v1/missions/runner-status", headers=auth_headers).json()
        if not status["running"]:
            return status
        time.sleep(0.5)
    raise AssertionError("mission runner did not finish in time")


def test_python_engine_executes_simple_mission(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    started = client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers)
    assert started.status_code == 200, started.text
    status = _wait_runner(client, auth_headers)
    detail = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert detail["status"] == "COMPLETED", detail
    assert detail["tasks"][0]["status"] == "COMPLETED"
    assert status["last_result"]["mission_id"] == created["id"]


def test_dependency_chain_executes_in_order(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "audit réseau complet de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    assert created["status"] == "WAITING_APPROVAL"
    decided = client.post(
        f"/api/v1/approvals/{created['approval_id']}/decide",
        json={"decision": "approve", "justification": "Audit de test du laboratoire"},
        headers=auth_headers,
    )
    assert decided.status_code == 200, decided.text
    started = client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers)
    assert started.status_code == 200, started.text
    _wait_runner(client, auth_headers)
    detail = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert detail["status"] == "COMPLETED", detail
    assert len(detail["tasks"]) == 4
    assert all(t["status"] == "COMPLETED" for t in detail["tasks"])

    # Dependency order proof from persisted timestamps.
    from backend.database.models import MissionTask

    db = get_session_factory()()
    try:
        rows = {t.id: t for t in db.query(MissionTask).filter(MissionTask.mission_id == created["id"]).all()}
        for task in rows.values():
            for dep in task.depends_on:
                assert rows[dep].finished_at <= task.started_at
    finally:
        db.close()


def test_mission_stop_is_cooperative(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    stopped = client.post(f"/api/v1/missions/{created['id']}/stop", headers=auth_headers)
    assert stopped.status_code == 200
    assert "coopératif" in stopped.json()["note"].lower()
    _wait_runner(client, auth_headers)
    detail = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert detail["status"] in {"PAUSED", "COMPLETED"}, detail


def test_scope_validation_blocks_tampered_task(client, auth_headers):
    from backend.database.models import MissionTask

    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    db = get_session_factory()()
    try:
        task = db.query(MissionTask).filter(MissionTask.mission_id == created["id"]).first()
        task.task_input = {**task.task_input, "target": "203.0.113.9"}  # tampered plan
        db.commit()
        db.refresh(task)
        assert task.task_input["target"] == "203.0.113.9"
    finally:
        db.close()
    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    _wait_runner(client, auth_headers)
    detail = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert detail["status"] == "FAILED", detail
    assert detail["tasks"][0]["status"] == "FAILED"
    db = get_session_factory()()
    try:
        task = db.get(MissionTask, detail["tasks"][0]["id"])
        assert "périmètre" in (task.error or "").lower() or "authorized" in (task.error or "").lower()
    finally:
        db.close()


def test_task_with_pending_approval_pauses_then_resumes(client, auth_headers):
    from backend.database.models import ApprovalRequest, MissionTask

    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    db = get_session_factory()()
    try:
        task = db.query(MissionTask).filter(MissionTask.mission_id == created["id"]).first()
        request = ApprovalRequest(action_type="task_execution", target_type="task", target_id=task.id, justification="Test approbation de tâche", requested_by="admin")
        db.add(request)
        db.commit()
        db.refresh(request)
        task.approval_id = request.id
        db.commit()
        approval_id = request.id
    finally:
        db.close()

    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    _wait_runner(client, auth_headers)
    paused = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert paused["status"] == "PAUSED", paused
    # The gate runs before start_task: no attempt is consumed by the refusal.
    assert paused["tasks"][0]["status"] in {"PENDING", "READY"}

    decided = client.post(f"/api/v1/approvals/{approval_id}/decide", json={"decision": "approve", "justification": "Approbation de test"}, headers=auth_headers)
    assert decided.status_code == 200, decided.text

    assert client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers).status_code == 200
    _wait_runner(client, auth_headers)
    resumed = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert resumed["status"] == "COMPLETED", resumed


def test_pilot_agents_execute_through_mission_engine(client, auth_headers):
    """Phase 6: the three pilot agents (discovery, vulnerabilities, reporting) run end-to-end."""
    pilots = [
        {"objective": "découverte de 127.0.0.1", "target": "127.0.0.1", "agent": "NetworkDiscoveryAgent"},
        {"objective": "corrélation des vulnérabilités", "agent": "VulnerabilityAnalysisAgent"},
        {"objective": "générer un rapport d'audit", "agent": "ReportingAgent"},
    ]
    for pilot in pilots:
        created = client.post(
            "/api/v1/missions",
            json={"objective": pilot["objective"], **({"target": pilot["target"]} if pilot.get("target") else {})},
            headers=auth_headers,
        )
        assert created.status_code == 201, created.text
        mission = created.json()
        assert any(t["agent_id"] == pilot["agent"] for t in mission["tasks"]), mission

        started = client.post(f"/api/v1/missions/{mission['id']}/run", headers=auth_headers)
        assert started.status_code == 200, started.text
        _wait_runner(client, auth_headers)

        detail = client.get(f"/api/v1/missions/{mission['id']}", headers=auth_headers).json()
        assert detail["status"] == "COMPLETED", detail
        task = next(t for t in detail["tasks"] if t["agent_id"] == pilot["agent"])
        assert task["status"] == "COMPLETED", task
        # Result Validator: structured data and the agent's real payload are persisted.
        assert isinstance(task["result"].get("data"), dict) and task["result"]["data"], task
        if pilot["agent"] == "ReportingAgent":
            assert task["result"]["data"].get("id")


def test_unapproved_mission_cannot_run(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "investigation d'incident"}, headers=auth_headers).json()
    assert created["status"] == "WAITING_APPROVAL"
    refused = client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers)
    assert refused.status_code == 409, refused.text


@pytest.mark.skipif(not langgraph_available(), reason="langgraph not installed on this host")
def test_langgraph_engine_when_available(client, auth_headers):
    from backend.database.models import Mission

    created = client.post("/api/v1/missions", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    db = get_session_factory()()
    try:
        db.get(Mission, created["id"]).engine = "langgraph"
        db.commit()
    finally:
        db.close()
    started = client.post(f"/api/v1/missions/{created['id']}/run", headers=auth_headers)
    assert started.status_code == 200, started.text
    _wait_runner(client, auth_headers)
    detail = client.get(f"/api/v1/missions/{created['id']}", headers=auth_headers).json()
    assert detail["status"] == "COMPLETED", detail


def test_high_risk_mission_waits_for_human_approval(client, auth_headers):
    created = client.post("/api/v1/missions", json={"objective": "investigation d'incident réseau"}, headers=auth_headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "WAITING_APPROVAL"
    assert body["approval_id"]

    decided = client.post(
        f"/api/v1/approvals/{body['approval_id']}/decide",
        json={"decision": "approve", "justification": "Investigation autorisée sur le laboratoire"},
        headers=auth_headers,
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["mission"]["status"] == "READY"
