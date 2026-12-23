"""Mission Planner: deterministic task decomposition with dependencies.

Plans are data-only (agent id + action + payload + depends_on). The Task Manager
validates each task against the agent whitelist before anything is persisted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from backend.contracts import AgentTask as AgentTaskContract
from backend.orchestration.analyzer import RequestAnalysis

# Template: list of (key, agent, action, payload builder, depends_on keys)
PLAN_TEMPLATES: dict[str, list[tuple[str, str, str, dict[str, Any], list[str]]]] = {
    "network_audit": [
        ("discovery", "NetworkDiscoveryAgent", "discover", {"target": "{target}"}, []),
        ("scan", "NetworkScannerAgent", "scan", {"target": "{target}", "ports": "22,80,443,445,3389", "tool": "auto"}, ["discovery"]),
        ("correlate", "VulnerabilityAnalysisAgent", "correlate", {}, ["scan"]),
        ("detect", "ThreatDetectionAgent", "evaluate", {}, ["correlate"]),
    ],
    "discovery": [
        ("discovery", "NetworkDiscoveryAgent", "discover", {"target": "{target}"}, []),
    ],
    "vulnerability_analysis": [
        ("correlate", "VulnerabilityAnalysisAgent", "correlate", {}, []),
        ("detect", "ThreatDetectionAgent", "evaluate", {}, ["correlate"]),
    ],
    "incident_investigation": [
        ("detect", "ThreatDetectionAgent", "evaluate", {}, []),
        ("triage", "IncidentResponseAgent", "triage", {"incident_id": "{incident_id}"}, ["detect"]),
    ],
    "configuration_audit": [
        ("backup", "ConfigurationAuditAgent", "backup", {"host_id": "{host_id}", "vendor": "auto", "protocol": "local"}, []),
        ("firewall", "FirewallSecurityAgent", "audit_saved_config", {}, ["backup"]),
    ],
    "monitoring": [
        ("probe", "NetworkMonitoringAgent", "probe", {"target": "{target}"}, []),
        ("detect", "ThreatDetectionAgent", "evaluate", {}, ["probe"]),
    ],
    "reporting": [
        ("report", "ReportingAgent", "generate", {"title": "Rapport d'audit", "format": "html"}, []),
    ],
}


@dataclass
class MissionPlan:
    intent: str
    tasks: list[AgentTaskContract]
    success_criteria: list[str]
    stop_conditions: list[str]
    parallelizable: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent": self.intent,
            "task_count": len(self.tasks),
            "tasks": [
                {"task_id": t.task_id, "agent_id": t.agent_id, "task_type": t.task_type, "priority": t.priority, "depends_on": t.input.get("depends_on", [])}
                for t in self.tasks
            ],
            "success_criteria": self.success_criteria,
            "stop_conditions": self.stop_conditions,
            "parallelizable": self.parallelizable,
            "warnings": self.warnings,
        }


def build_plan(analysis: RequestAnalysis, mission_id: str, context: dict[str, Any] | None = None) -> MissionPlan:
    context = context or {}
    template = PLAN_TEMPLATES.get(analysis.intent, PLAN_TEMPLATES["discovery"])
    placeholders = {
        "target": analysis.target or "",
        "incident_id": str(context.get("incident_id", "")),
        "host_id": str(context.get("host_id", "")),
    }
    warnings: list[str] = []
    task_ids: dict[str, str] = {}
    tasks: list[AgentTaskContract] = []
    for index, (key, agent, action, payload_template, depends_on_keys) in enumerate(template):
        payload = {
            field_name: (value.format(**placeholders) if isinstance(value, str) else value)
            for field_name, value in payload_template.items()
        }
        missing = [value for value in payload.values() if isinstance(value, str) and value == ""]
        if missing:
            warnings.append(f"Tâche '{key}' : paramètre requis manquant ({missing}) - elle échouera explicitement.")
        depends_on = [task_ids[k] for k in depends_on_keys if k in task_ids]
        contract = AgentTaskContract(
            mission_id=mission_id,
            agent_id=agent,
            task_type=action,
            priority=max(0, 9 - index),
            input={**payload, "depends_on": depends_on},
        )
        task_ids[key] = contract.task_id
        tasks.append(contract)
    dependency_count = sum(len(t.input.get("depends_on", [])) for t in tasks)
    return MissionPlan(
        intent=analysis.intent,
        tasks=tasks,
        success_criteria=[
            "Toutes les tâches du plan sont terminées (COMPLETED).",
            "Aucune tâche échouée après le nombre maximal de tentatives.",
            "Chaque résultat contient des preuves ou une raison d'indisponibilité explicite.",
        ],
        stop_conditions=[
            "Annulation demandée par l'utilisateur.",
            "Cible sortie du périmètre autorisé.",
            "Ressources insuffisantes (Resource Manager).",
            "Approbation refusée pour une mission à risque.",
        ],
        parallelizable=dependency_count == 0 and len(tasks) > 1,
        warnings=warnings,
    )
