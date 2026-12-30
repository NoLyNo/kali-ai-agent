"""Kali modules C: persisted agent lifecycle driving the existing orchestrator."""

from __future__ import annotations

import pytest

from backend.database.base import get_session_factory
from backend.database.models import AgentLifecycleState
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _force_running() -> None:
    """Safety net so a failing test never leaves the agent stopped for the rest of the suite."""
    db = get_session_factory()()
    try:
        row = db.get(AgentLifecycleState, "global")
        if row is not None and row.state != "RUNNING":
            row.state = "RUNNING"
            db.commit()
    finally:
        db.close()


def test_default_state_is_running_and_persisted(client, auth_headers):
    body = client.get("/api/v1/agents/lifecycle", headers=auth_headers).json()
    assert body["state"] == "RUNNING"  # a fresh platform behaves as before
    assert body["running"] is True
    assert body["note"]

    db = get_session_factory()()
    try:
        row = db.get(AgentLifecycleState, "global")
        assert row is not None and row.state == "RUNNING"
    finally:
        db.close()


def test_stop_blocks_dispatch_then_start_restores(client, auth_headers):
    from backend.agents.orchestrator import orchestrator
    from backend.core.errors import Conflict

    stopped = client.post("/api/v1/agents/control", json={"action": "stop"}, headers=auth_headers)
    assert stopped.status_code == 200, stopped.text
    assert stopped.json()["state"] == "STOPPED"
    try:
        db = get_session_factory()()
        try:
            with pytest.raises(Conflict):
                orchestrator.dispatch(db, "NetworkDiscoveryAgent", "discover", {"target": "127.0.0.1"}, actor="admin")
        finally:
            db.close()
    finally:
        started = client.post("/api/v1/agents/control", json={"action": "start"}, headers=auth_headers)
        assert started.status_code == 200, started.text
        assert started.json()["state"] == "RUNNING"
        steps = {step["step"]: step["status"] for step in started.json()["steps"]}
        assert steps == {"config": "ok", "tool_registry": "ok", "ai_memory": "ok", "orchestrator": "ok"}

    task = client.post("/api/v1/tasks", json={"agent": "NetworkDiscoveryAgent", "action": "discover", "payload": {"target": "127.0.0.1"}}, headers=auth_headers)
    assert task.status_code == 200, task.text


def test_lifecycle_transitions_are_controlled():
    from backend.agents.lifecycle import agent_lifecycle
    from backend.core.errors import Conflict

    db = get_session_factory()()
    try:
        row = agent_lifecycle._row(db)
        original = row.state
        row.state = "STOPPED"
        db.commit()
        try:
            with pytest.raises(Conflict):
                agent_lifecycle._transition(row, "RUNNING")  # STOPPED → RUNNING forbidden
            agent_lifecycle._transition(row, "STARTING")
            agent_lifecycle._transition(row, "RUNNING")
            db.commit()
        finally:
            row.state = original
            db.commit()
    finally:
        db.close()
    _force_running()


def test_lifecycle_rbac(client):
    create_user("viewer_life", "viewer")
    viewer = _auth(client, "viewer_life", "ViewerPassword123!")
    assert client.get("/api/v1/agents/lifecycle", headers=viewer).status_code == 200
    assert client.post("/api/v1/agents/control", json={"action": "stop"}, headers=viewer).status_code == 403
