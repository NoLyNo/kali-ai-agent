"""AI-1: backward compatibility of the extended contracts (old payloads still valid)."""

from __future__ import annotations

from backend.contracts.assistant import AssistantRequest, AssistantResponse
from backend.contracts.mission_plan import MissionPlan, MissionPlanStep
from backend.contracts.tasks import AgentResult, AgentTask


def test_old_agent_task_payload_still_validates():
    task = AgentTask(mission_id="m1", agent_id="NetworkDiscoveryAgent", task_type="discover")
    assert task.parent_task_id is None
    assert task.required_capabilities == []
    assert task.resource_estimate == {}
    # New fields are optional and settable.
    enriched = AgentTask(
        mission_id="m1",
        agent_id="NetworkDiscoveryAgent",
        task_type="discover",
        parent_task_id="parent",
        source_agent="Orchestrator",
        destination_agent="NetworkDiscoveryAgent",
        required_capabilities=["discover"],
        permission_reference="perm:1",
        resource_estimate={"ram_mb": 128},
    )
    assert enriched.parent_task_id == "parent"


def test_old_agent_result_payload_still_validates():
    result = AgentResult(task_id="t1", agent_id="a1", status="ok")
    assert result.evidence_references == []
    assert result.error_code is None


def test_old_mission_plan_step_payload_still_validates():
    step = MissionPlanStep(step_id="s1", description="discover", agent_id="NetworkDiscoveryAgent")
    assert step.approval_status == "not_required"
    assert step.execution_status == "PLANNED"
    assert step.required_tools == []
    plan = MissionPlan(mission_id="m1", objective="audit", mission_type="network_audit", execution_steps=[step])
    assert plan.execution_steps[0].step_id == "s1"


def test_old_assistant_contracts_still_validates():
    request = AssistantRequest(message="bonjour")
    assert request.mode.value == "general"
    response = AssistantResponse(conversation_id="c1", intent="GENERAL_ASSISTANCE", mode="general", answer="ok", provider="local_rules")
    assert response.intent.value == "GENERAL_ASSISTANCE"
