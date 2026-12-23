"""Lazy agent loader (loads only the requested agent to stay within 8 GB RAM)."""

from __future__ import annotations

import importlib

from backend.core.errors import ValidationError

AGENT_MODULES: dict[str, tuple[str, str]] = {
    "NetworkDiscoveryAgent": ("backend.agents.discovery_agent", "DiscoveryAgent"),
    "NetworkScannerAgent": ("backend.agents.scanner_agent", "NetworkScannerAgent"),
    "VulnerabilityAnalysisAgent": ("backend.agents.vulnerability_agent", "VulnerabilityAnalysisAgent"),
    "ConfigurationAuditAgent": ("backend.agents.config_audit_agent", "ConfigurationAuditAgent"),
    "NetworkMonitoringAgent": ("backend.agents.monitoring_agent", "NetworkMonitoringAgent"),
    "ThreatDetectionAgent": ("backend.agents.threat_detection_agent", "ThreatDetectionAgent"),
    "AISecurityAdvisor": ("backend.agents.advisor_agent", "AISecurityAdvisor"),
    "ReportingAgent": ("backend.agents.reporting_agent", "ReportingAgent"),
    "KnowledgeAgent": ("backend.agents.knowledge_agent", "KnowledgeAgent"),
    "NetworkArchitectAgent": ("backend.agents.network_architect_agent", "NetworkArchitectAgent"),
    "FirewallSecurityAgent": ("backend.agents.firewall_security_agent", "FirewallSecurityAgent"),
    "ActiveDirectorySecurityAgent": ("backend.agents.ad_security_agent", "ActiveDirectorySecurityAgent"),
    "IncidentResponseAgent": ("backend.agents.incident_response_agent", "IncidentResponseAgent"),
    "ComplianceAgent": ("backend.agents.compliance_agent", "ComplianceAgent"),
}


def load_agent(name: str):
    if name not in AGENT_MODULES:
        raise ValidationError("Unknown agent", {"agent": name, "available": sorted(AGENT_MODULES)})
    module_name, class_name = AGENT_MODULES[name]
    module = importlib.import_module(module_name)
    return getattr(module, class_name)()


def agent_catalog() -> list[dict[str, object]]:
    return [
        {"name": name, "module": module, "class": cls}
        for name, (module, cls) in sorted(AGENT_MODULES.items())
    ]
