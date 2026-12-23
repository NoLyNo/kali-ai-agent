"""Mission plan builder and REAL dry run.

The dry run validates a plan against the real system state (tool compatibility,
argument validators, scope, permissions, dependencies, resources) and NEVER
executes a tool: its status is `SIMULATED`, never `EXECUTED`.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.contracts.agents import ACTION_RISK
from backend.contracts.mission_plan import MissionPlan, MissionPlanStep, ResourceEstimate
from backend.orchestration.analyzer import RequestAnalysis
from backend.orchestration.planner import build_plan

# Deterministic hint: which real tool an agent action would use (None = no tool).
ACTION_TOOLS: dict[str, str] = {
    "discover": "local_arp_table",
    "scan": "local_tcp_probe",
    "probe": "local_icmp_latency",
    "capture": "tshark",
    "backup": "ssh_config_read",
}

STEP_DESCRIPTIONS = {
    "discover": "Découverte des hôtes du périmètre autorisé",
    "scan": "Scan borné des ports/services des hôtes",
    "correlate": "Corrélation des services détectés avec les CVE",
    "evaluate": "Évaluation des règles de détection",
    "probe": "Sonde de disponibilité/latence",
    "backup": "Collecte et audit de la configuration",
}

FAILURE_HANDLING = "2 tentatives bornées puis tâche FAILED ; les dépendants sont SKIPPED (jamais de reprise silencieuse)."


def build_mission_plan(db: Session, analysis: RequestAnalysis, mission_id: str, context: dict[str, Any] | None = None) -> MissionPlan:
    base = build_plan(analysis, mission_id, context or {})
    steps: list[MissionPlanStep] = []
    dependencies: dict[str, list[str]] = {}
    tools: set[str] = set()

    for index, task in enumerate(base.tasks):
        tool_id = ACTION_TOOLS.get(task.task_type)
        if tool_id:
            tools.add(tool_id)
        dependencies[task.task_id] = list(task.input.get("depends_on", []))
        steps.append(
            MissionPlanStep(
                step_id=task.task_id,
                description=STEP_DESCRIPTIONS.get(task.task_type, f"{task.agent_id} → {task.task_type}"),
                agent_id=task.agent_id,
                action=task.task_type,
                tool_id=tool_id,
                validated_arguments={k: v for k, v in task.input.items() if k not in {"depends_on"}},
                prerequisites=list(task.input.get("depends_on", [])),
                required_permissions=[],
                risk_level=ACTION_RISK.get(task.task_type, "low"),
                timeout_seconds=task.timeout_seconds,
                expected_output=f"Résultat structuré de {task.agent_id}.{task.task_type}",
                success_criteria=["statut ok", "résultat structuré non vide"],
                failure_handling=FAILURE_HANDLING,
                depends_on=list(task.input.get("depends_on", [])),
            )
        )

    # Resource estimate from the real configured limits (documented heuristic).
    from backend.core.config import get_settings
    from backend.kali_tools.intelligence import estimate_resources

    settings = get_settings()
    target_count = 1
    if analysis.target:
        try:
            import ipaddress

            target_count = min(ipaddress.ip_network(analysis.target, strict=False).num_addresses, 256)
        except ValueError:
            target_count = 1
    estimates = [estimate_resources(tool, target_count) for tool in sorted(tools)]
    resource = ResourceEstimate(
        ram_mb=max((e["estimated_ram_mb"] for e in estimates), default=settings.tool_memory_mb),
        duration_seconds=sum(e["estimated_duration_seconds"] for e in estimates) or None,
        concurrency=settings.max_concurrent_tools,
        heavy_tools=[t for t in sorted(tools) if t in {"tshark", "tcpdump"}],
        assumptions=[a for e in estimates for a in e["assumptions"][:1]] or ["durée non estimable sans outil identifié"],
    )

    permissions: list[str] = []
    for task in base.tasks:
        from backend.agents.registry import load_agent

        permission = load_agent(task.agent_id).required_permission
        if permission not in permissions:
            permissions.append(permission)

    approval_requirements = []
    if analysis.risk_level in {"high", "critical"}:
        approval_requirements.append(f"risque global {analysis.risk_level} : approbation humaine avant exécution")
    if any(s.risk_level in {"high", "critical"} for s in steps):
        approval_requirements.append("au moins une étape à risque élevé (approbation de la mission)")
    if target_count > 64:
        approval_requirements.append("cible large (> 64 adresses) : vérifier le périmètre avant exécution")

    return MissionPlan(
        mission_id=mission_id,
        objective=analysis.objective,
        mission_type=analysis.intent,
        scope=analysis.target,
        target_assets=[analysis.target] if analysis.target else [],
        selected_agents=sorted({s.agent_id for s in steps}),
        selected_tools=sorted(tools),
        execution_steps=steps,
        dependencies=dependencies,
        resource_estimate=resource,
        risk_assessment={
            "overall": analysis.risk_level,
            "max_step_risk": max((s.risk_level for s in steps), key=lambda r: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(r, 0), default="low"),
            "scope_valid": analysis.scope_valid,
            "rationale": analysis.rationale,
        },
        required_permissions=permissions,
        approval_requirements=approval_requirements,
        validation_criteria=base.success_criteria,
        rollback_strategy="Aucune modification de configuration dans ce plan : l'exécution est en lecture/scan borné. Toute action corrective passe par le workflow d'approbation et de sauvegarde existant.",
        status="draft",
    )


def dry_run_plan(db: Session, plan: MissionPlan, user) -> dict[str, Any]:
    """Validate the plan against real state. No tool is ever executed here."""
    from backend.kali_tools.compatibility import check_compatibility
    from backend.security.authorization import authorization_engine
    from backend.contracts.authorization import AuthorizationRequest
    from backend.tools.registry import tool_registry

    step_results = []
    blocking: list[str] = []
    warnings: list[str] = []

    ids = {s.step_id for s in plan.execution_steps}
    for step in plan.execution_steps:
        checks: list[dict[str, Any]] = []

        unknown_deps = [d for d in step.depends_on if d not in ids]
        checks.append({"check": "dépendances", "ok": not unknown_deps, "detail": f"{len(step.depends_on)} dépendance(s)" if not unknown_deps else f"inconnues: {unknown_deps}"})
        if unknown_deps:
            blocking.append(f"{step.step_id}: dépendance inconnue")

        decision = authorization_engine.authorize(
            db,
            user=user,
            request=AuthorizationRequest(operation=step.action or "read", tool_id=step.tool_id, target=plan.scope),
        )
        checks.append({"check": "autorisation", "ok": decision.allowed, "detail": f"niveau {decision.category} · {decision.reason}"[:220]})
        if decision.requires_approval:
            warnings.append(f"{step.step_id}: approbation humaine requise (niveau C)")
        if not decision.allowed and decision.category == "D":
            blocking.append(f"{step.step_id}: {decision.reason}")

        if step.tool_id:
            compatibility = check_compatibility(db, step.tool_id)
            checks.append({"check": "compatibilité outil", "ok": compatibility["status"] == "AVAILABLE", "detail": f"{step.tool_id}: {compatibility['status']} · {compatibility['reason']}"[:220]})
            if compatibility["status"] != "AVAILABLE":
                warnings.append(f"{step.step_id}: outil {step.tool_id} {compatibility['status']}")
            try:
                spec = tool_registry.get(step.tool_id)
                filtered = {k: v for k, v in step.validated_arguments.items() if k in spec.args}
                spec.build_argv(filtered)  # argument validation only
                checks.append({"check": "arguments", "ok": True, "detail": f"{sorted(filtered)} validés"})
            except Exception as exc:  # noqa: BLE001 - validation errors are reported
                checks.append({"check": "arguments", "ok": False, "detail": str(exc)[:220]})
                blocking.append(f"{step.step_id}: arguments invalides")

        step_results.append(
            {
                "step_id": step.step_id,
                "agent_id": step.agent_id,
                "tool_id": step.tool_id,
                "simulated": True,
                "checks": checks,
                "ok": all(c["ok"] for c in checks),
            }
        )

    from backend.resources.manager import resource_manager

    resources = resource_manager.snapshot()
    if resources["status"] == "critical":
        blocking.append("ressources insuffisantes (RAM)")
    elif resources["status"] == "warn":
        warnings.append("ressources justes : exécution séquentielle recommandée")

    from backend.execution_intelligence import forecast_resources

    forecast = forecast_resources(plan)
    if forecast["verdict"] == "critical":
        blocking.append("prévision de ressources critique (RAM)")
    elif forecast["verdict"] == "warn":
        warnings.append("prévision de ressources juste : exécution séquentielle recommandée")

    return {
        "mission_id": plan.mission_id,
        "status": "SIMULATED",  # never EXECUTED
        "executed": False,
        "would_execute": not blocking,
        "blocking": blocking,
        "warnings": warnings,
        "steps": step_results,
        "resources": {"status": resources["status"], "ram_available_mb": resources["ram"]["available_mb"], "profile": resources["profile"]},
        "resource_forecast": forecast,
        "note": "Dry Run : aucun outil de sécurité n'a été lancé. Seules la présence des outils, les arguments, le périmètre, les permissions, les dépendances, les ressources et les approbations ont été vérifiés.",
    }
