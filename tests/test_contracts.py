"""Phase 1 of the orchestration plan: Pydantic contracts and mission state machine."""

from __future__ import annotations

import pytest
from pydantic import ValidationError as PydanticValidationError

from backend.agents.registry import AGENT_MODULES, load_agent
from backend.contracts import (
    AgentEvent,
    AgentMessage,
    AgentResult,
    AgentTask,
    BaseAgentContract,
    MissionStatus,
    assert_transition,
    can_transition,
)
from backend.core.errors import ValidationError


def test_every_existing_agent_has_a_valid_contract():
    domains = set()
    for name in AGENT_MODULES:
        contract = BaseAgentContract.from_legacy(load_agent(name))
        assert contract.agent_id == name
        assert contract.capabilities, name
        assert contract.domain in {"red", "blue", "purple", "netadmin", "core"}
        assert all(c.domain == contract.domain for c in contract.capabilities)
        domains.add(contract.domain)
    assert len(AGENT_MODULES) == 14
    assert {"red", "blue", "netadmin"} <= domains


def test_mission_state_machine():
    assert can_transition(MissionStatus.PENDING, MissionStatus.PLANNING)
    assert can_transition("RUNNING", "PAUSED")
    assert can_transition("PAUSED", "RUNNING")
    assert not can_transition("COMPLETED", "RUNNING")
    assert not can_transition("CANCELLED", "PLANNING")
    assert not can_transition("BOGUS", "RUNNING")
    assert assert_transition("FAILED", "PLANNING") == MissionStatus.PLANNING
    with pytest.raises(ValidationError):
        assert_transition("COMPLETED", "RUNNING")
    with pytest.raises(ValidationError):
        assert_transition("UNKNOWN", "RUNNING")


def test_agent_task_contract_defaults_and_bounds():
    task = AgentTask(mission_id="m1", agent_id="NetworkDiscoveryAgent", task_type="discover")
    assert task.task_id and task.correlation_id
    assert task.approval == "not_required"
    assert 0 <= task.priority <= 9
    with pytest.raises(PydanticValidationError):
        AgentTask(mission_id="m1", agent_id="a", task_type="x", priority=12)
    with pytest.raises(PydanticValidationError):
        AgentTask(mission_id="m1", agent_id="a", task_type="x", approval="maybe")


def test_agent_result_contract_bounds():
    res = AgentResult(task_id="t", agent_id="a", status="ok", confidence=0.9)
    assert res.status == "ok"
    with pytest.raises(PydanticValidationError):
        AgentResult(task_id="t", agent_id="a", status="ok", confidence=1.5)
    with pytest.raises(PydanticValidationError):
        AgentResult(task_id="t", agent_id="a", status="invented")


def test_messages_never_carry_commands():
    msg = AgentMessage(event=AgentEvent.FINDING_DISCOVERED, mission_id="m1", agent_id="agent1", payload={"target": "127.0.0.1", "ports": [22, 80]})
    assert msg.message_id and msg.correlation_id
    with pytest.raises(PydanticValidationError):
        AgentMessage(event=AgentEvent.TASK_ASSIGNED, mission_id="m1", agent_id="agent1", payload={"command": "rm -rf /"})
    with pytest.raises(PydanticValidationError):
        AgentMessage(event=AgentEvent.TASK_ASSIGNED, mission_id="m1", agent_id="agent1", payload={"nested": {"argv": ["nmap"]}})


def test_legacy_result_adapter():
    from backend.agents.base import AgentResult as LegacyResult

    legacy = LegacyResult(agent="NetworkDiscoveryAgent", status="ok", data={"hosts": 1})
    adapted = AgentResult.from_legacy(legacy, "NetworkDiscoveryAgent", task_id="t1", execution_time_ms=12)
    assert adapted.status == "ok"
    assert adapted.execution_time_ms == 12
    assert adapted.confidence > 0.5

    failed = LegacyResult(agent="X", status="denied", error="hors périmètre")
    adapted_failed = AgentResult.from_legacy(failed, "X")
    assert adapted_failed.status == "denied"
    assert adapted_failed.errors == ["hors périmètre"]
