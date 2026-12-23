"""API request/response schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.core.errors import AppError


class ErrorBody(BaseModel):
    code: str
    message: str
    context: dict[str, Any] = Field(default_factory=dict)


class ErrorResponse(BaseModel):
    detail: ErrorBody


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class LoginResponse(BaseModel):
    access_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    mfa_required: bool = False
    mfa_token: str | None = None


class MfaCode(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class MfaVerify(BaseModel):
    mfa_token: str = Field(min_length=10, max_length=4096)
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class MfaSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    note: str = "Ajoutez ce secret dans votre application d'authentification, puis activez avec un code."


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    email: str = Field(max_length=160)
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(default="viewer", pattern=r"^(viewer|analyst|operator|admin)$")

    @field_validator("password")
    @classmethod
    def password_strength(cls, value: str) -> str:
        if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
            raise ValueError("password must contain at least one letter and one digit")
        return value


class UserOut(ORMModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    mfa_enabled: bool
    created_at: datetime


class NetworkCreate(BaseModel):
    cidr: str = Field(min_length=3, max_length=64)
    name: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=1000)


class NetworkOut(ORMModel):
    id: str
    cidr: str
    name: str
    description: str
    active: bool
    created_at: datetime


class TaskCreate(BaseModel):
    agent: str = Field(min_length=2, max_length=64)
    action: str = Field(min_length=2, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class TaskOut(ORMModel):
    id: str
    agent: str
    action: str
    payload: dict[str, Any]
    status: str
    result: dict[str, Any]
    error: str | None
    requested_by: str | None
    trace_id: str
    created_at: datetime


class DiscoverRequest(BaseModel):
    target: str = Field(description="Authorized IP, comma-separated IPs or CIDR")
    tool: str = Field(default="auto", description="Registered discovery tool name or 'auto'")


class ScanRequest(BaseModel):
    target: str = Field(description="Authorized IP, comma-separated IPs or CIDR")
    ports: str = Field(default="22,80,443,445,3389")
    tool: str = Field(default="auto", description="'auto' or 'nmap'")
    service_detection: bool = Field(default=False, description="Slower nmap -sV version probing")


class FindingStatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(potential|confirmed|unverified|false_positive|accepted_risk|remediated)$")
    evidence: dict[str, Any] = Field(default_factory=dict)
    note: str = ""


class VulnerabilityScanRequest(BaseModel):
    target: str | None = Field(default=None, max_length=64)
    host_id: str | None = Field(default=None, max_length=32)


class RemediationPlanRequest(BaseModel):
    finding_id: str = Field(min_length=2, max_length=64)


class RemediationDecision(BaseModel):
    decision: str = Field(pattern=r"^(approve|reject)$")
    justification: str = Field(min_length=3, max_length=1000)


class AlertStatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(open|acknowledged|resolved|false_positive)$")


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern=r"^(approve|reject)$")
    justification: str = Field(min_length=3, max_length=1000)


class BackupRequest(BaseModel):
    host_id: str
    vendor: str = Field(default="auto")
    protocol: str = Field(default="ssh", pattern=r"^(ssh|snmp|local)$")
    credential_id: str | None = None
    config_type: str = "running-config"
    username: str | None = None
    filename: str | None = None


class RestoreRequest(BaseModel):
    backup_id: str
    justification: str = Field(min_length=10, max_length=1000)


class VerifyRestoreRequest(BaseModel):
    approval_id: str
    username: str | None = Field(default=None, max_length=64)
    port: int = Field(default=22, ge=1, le=65535)


class ChatRequest(BaseModel):
    message: str = Field(min_length=2, max_length=4000)
    use_rag: bool = True
    provider: str | None = None
    conversation_id: str | None = Field(default=None, max_length=32)


class CampaignCreate(BaseModel):
    name: str = Field(min_length=3, max_length=128)
    objective: str = Field(default="", max_length=2000)
    level: str = Field(default="R1", pattern=r"^(R1|R2|R3|R4)$")
    target: str = Field(min_length=3, max_length=64)
    allowed_tools: list[str] = Field(default_factory=list, max_length=40)
    risk_level: str = Field(default="low", pattern=r"^(low|medium|high|critical)$")


class CampaignDecision(BaseModel):
    decision: str = Field(pattern=r"^(approve|reject)$")
    justification: str = Field(min_length=3, max_length=1000)


class ProviderSettingsUpdate(BaseModel):
    api_key: str | None = Field(default=None, max_length=4096)
    model: str | None = Field(default=None, max_length=128)
    base_url: str | None = Field(default=None, max_length=256)
    enabled: bool | None = None


class KnowledgeCase(BaseModel):
    query: str = Field(min_length=2, max_length=500)
    expected_title: str = Field(min_length=1, max_length=256)


class KnowledgeEvaluation(BaseModel):
    cases: list[KnowledgeCase] = Field(min_length=1, max_length=50)
    top_k: int = Field(default=5, ge=1, le=20)
    compare_modes: bool = False


class KnowledgeVersion(BaseModel):
    content: str = Field(min_length=10, max_length=5_000_000)


class KnowledgeDocumentCreate(BaseModel):
    title: str = Field(min_length=2, max_length=256)
    source: str = Field(default="manual", max_length=256)
    doc_type: str = Field(default="documentation", max_length=64)
    content: str = Field(min_length=10)
    version: str = "1"


class ReportCreate(BaseModel):
    title: str = Field(default="Audit de sécurité", min_length=2, max_length=256)
    report_type: str = Field(default="audit", max_length=64)
    format: str = Field(default="html", pattern=r"^(html|pdf)$")


class CVEImport(BaseModel):
    cves: list[dict[str, Any]] = Field(min_length=1, max_length=20000)


class CredentialCreate(BaseModel):
    name: str = Field(min_length=3, max_length=64)
    kind: str = Field(pattern=r"^(ssh_key|snmp_v3|https_token|winrm_password)$")
    payload: dict[str, Any] = Field(default_factory=dict)


class ConnectionCreate(BaseModel):
    protocol: str = Field(pattern=r"^(ssh|snmp_v3|https_rest|winrm)$")
    config: dict[str, Any] = Field(default_factory=dict)
    credential_id: str | None = Field(default=None, max_length=32)
    credential: CredentialCreate | None = None


class EquipmentOnboard(BaseModel):
    target: str = Field(min_length=3, max_length=64, description="Single authorized IP address")
    vendor: str = Field(default="auto", max_length=64)
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.@\-]+$", description="Explicit SSH username (never guessed)")
    port: int = Field(default=22, ge=1, le=65535)
    config_type: str = Field(default="running-config", pattern=r"^(running-config|startup-config)$")
    scan_ports: str = Field(default="22,23,80,443,161,445,3389,8080", max_length=256)


class CVESyncRequest(BaseModel):
    feeds: list[str] = Field(default_factory=lambda: ["cisa_kev", "epss"], max_length=5)
    max_results: int = Field(default=100, ge=1, le=2000)
    keyword: str | None = Field(default=None, max_length=80)
    # CVE.org: explicit bounded list of CVE ids.
    cve_ids: list[str] = Field(default_factory=list, max_length=20)
    # OSV: one package/version query.
    package: dict[str, str] | None = None
    # Vendor bulletins: validated JSON records (offline import).
    bulletins: list[dict[str, Any]] = Field(default_factory=list, max_length=500)


def error_response(exc: AppError) -> dict[str, Any]:
    return {"detail": exc.to_dict()}
