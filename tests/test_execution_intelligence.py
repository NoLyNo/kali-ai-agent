"""Kali modules Phase 7: execution intelligence (advisory only, never executes)."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import ScanResult


def test_plan_preview_includes_execution_intelligence(client, auth_headers):
    body = client.post("/api/v1/missions/plan", json={"objective": "découverte de 127.0.0.1", "target": "127.0.0.1"}, headers=auth_headers).json()
    intel = body["execution_intelligence"]
    assert {"tool_recommendations", "redundancy", "execution_order", "resource_forecast"} <= set(intel)
    assert intel["execution_order"]["valid"] is True
    assert intel["execution_order"]["order"]
    assert intel["resource_forecast"]["verdict"] in {"ok", "warn", "critical"}
    assert intel["resource_forecast"]["ram_available_mb"] > 0
    assert intel["resource_forecast"]["recommendation"]
    recommendation = intel["tool_recommendations"][0]
    assert recommendation["explanation"]
    assert "aucune action" in intel["note"].lower()


def test_redundant_scan_detection(client, auth_headers):
    from backend.execution_intelligence import detect_redundant_scans

    db = get_session_factory()()
    try:
        db.add(ScanResult(tool="local_tcp_probe", target="127.0.0.1", status="ok", raw_summary="", parsed={}, command_display=""))
        db.commit()
        recent = detect_redundant_scans(db, "127.0.0.1")
        assert recent["redundant"] is True
        assert recent["recent_scans"] >= 1
        assert "127.0.0.1" in recent["reason"]

        fresh = detect_redundant_scans(db, "192.0.2.99")
        assert fresh["redundant"] is False
        assert detect_redundant_scans(db, None)["reason"] == "aucune cible réseau dans le plan"
    finally:
        db.close()


def test_execution_order_respects_dependencies():
    from backend.contracts.mission_plan import MissionPlan, MissionPlanStep
    from backend.execution_intelligence import optimize_order

    plan = MissionPlan(
        mission_id="m",
        objective="test",
        mission_type="network_audit",
        execution_steps=[
            MissionPlanStep(step_id="s3", description="detect", agent_id="ThreatDetectionAgent", action="evaluate", depends_on=["s2"]),
            MissionPlanStep(step_id="s1", description="discover", agent_id="NetworkDiscoveryAgent", action="discover", tool_id="local_arp_table"),
            MissionPlanStep(step_id="s2", description="scan", agent_id="NetworkScannerAgent", action="scan", tool_id="local_tcp_probe", depends_on=["s1"]),
        ],
    )
    result = optimize_order(plan)
    assert result["valid"] is True
    assert result["order"] == ["s1", "s2", "s3"]
    assert result["heavy_steps"] == []  # local_tcp_probe is not a heavy tool

    heavy_plan = MissionPlan(
        mission_id="h",
        objective="capture",
        mission_type="traffic_analysis",
        execution_steps=[MissionPlanStep(step_id="c1", description="capture", agent_id="AgentX", action="capture", tool_id="tshark")],
    )
    assert optimize_order(heavy_plan)["heavy_steps"] == ["c1"]

    cyclic = MissionPlan(
        mission_id="m",
        objective="cycle",
        mission_type="test",
        execution_steps=[
            MissionPlanStep(step_id="a", description="a", agent_id="AgentX", depends_on=["b"]),
            MissionPlanStep(step_id="b", description="b", agent_id="AgentX", depends_on=["a"]),
        ],
    )
    invalid = optimize_order(cyclic)
    assert invalid["valid"] is False
    assert "cycle" in invalid["reason"]
