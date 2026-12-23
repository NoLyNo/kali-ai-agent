"""Agent contracts: capabilities, domain and legacy adapter.

The existing agents (backend/agents) keep their dataclass interface; this module
describes them with a Pydantic contract consumed by the future Agent Router.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

AgentDomain = Literal["red", "blue", "purple", "netadmin", "core"]
RiskLevel = Literal["low", "medium", "high", "critical"]
AgentStatus = Literal["available", "busy", "unavailable", "disabled"]

# Domain of each existing agent (used by the four coordinators).
AGENT_DOMAINS: dict[str, AgentDomain] = {
    "NetworkDiscoveryAgent": "netadmin",
    "NetworkScannerAgent": "red",
    "VulnerabilityAnalysisAgent": "red",
    "ConfigurationAuditAgent": "netadmin",
    "NetworkMonitoringAgent": "blue",
    "ThreatDetectionAgent": "blue",
    "AISecurityAdvisor": "core",
    "ReportingAgent": "core",
    "KnowledgeAgent": "core",
    "NetworkArchitectAgent": "netadmin",
    "FirewallSecurityAgent": "blue",
    "ActiveDirectorySecurityAgent": "red",
    "IncidentResponseAgent": "blue",
    "ComplianceAgent": "purple",
}

ACTION_RISK: dict[str, RiskLevel] = {
    "discover": "low",
    "scan": "medium",
    "correlate": "low",
    "sync_feeds": "low",
    "import_cves": "low",
    "set_status": "medium",
    "backup": "medium",
    "audit_config": "low",
    "probe": "medium",
    "snapshot": "low",
    "advise": "low",
    "chat": "low",
    "generate": "low",
    "ingest": "low",
    "search": "low",
    "analyze_topology": "low",
    "plan_segmentation": "low",
    "analyze_exposure": "medium",
    "audit_saved_config": "low",
    "analyze_export": "low",
    "triage": "low",
    "evaluate": "low",
}


class AgentCapability(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    domain: AgentDomain
    risk_level: RiskLevel = "low"


class BaseAgentContract(BaseModel):
    agent_id: str = Field(min_length=2, max_length=64)
    agent_name: str = Field(min_length=2, max_length=64)
    domain: AgentDomain
    description: str = ""
    capabilities: list[AgentCapability] = Field(default_factory=list)
    version: str = "1.0"
    status: AgentStatus = "available"
    permissions: list[str] = Field(default_factory=list)
    resource_profile: str = "light"

    @classmethod
    def from_legacy(cls, agent: Any, status: AgentStatus = "available") -> "BaseAgentContract":
        """Adapt an existing BaseAgent instance without changing its interface."""
        name = getattr(agent, "name", agent.__class__.__name__)
        domain = AGENT_DOMAINS.get(name, "core")
        actions = list(getattr(agent, "actions", ()))
        return cls(
            agent_id=name,
            agent_name=name,
            domain=domain,
            description=(agent.__class__.__doc__ or "").strip().splitlines()[0] if agent.__class__.__doc__ else "",
            capabilities=[
                AgentCapability(name=action, domain=domain, risk_level=ACTION_RISK.get(action, "low"))
                for action in actions
            ],
            status=status,
            permissions=[getattr(agent, "required_permission", "read")],
            resource_profile="light",
        )
