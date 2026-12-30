"""SQLAlchemy 2 data model. All results carry provenance and timestamps."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="viewer", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sessions: Mapped[list["SessionToken"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class SessionToken(TimestampMixin, Base):
    __tablename__ = "session_tokens"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64))
    user: Mapped[User] = relationship(back_populates="sessions")


class AuthorizedNetwork(TimestampMixin, Base):
    __tablename__ = "authorized_networks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    cidr: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64))


class Host(TimestampMixin, Base):
    __tablename__ = "hosts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    ip: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    mac: Mapped[str | None] = mapped_column(String(32))
    hostname: Mapped[str | None] = mapped_column(String(255))
    vendor: Mapped[str | None] = mapped_column(String(128))
    device_type: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    os_guess: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    criticality: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    management_protocol: Mapped[str | None] = mapped_column(String(32))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    discovery_source: Mapped[str | None] = mapped_column(String(128))
    # Distinct lifecycle states: discovered != identified != reachable != authenticated != managed
    identification_status: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown", nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float)
    management_status: Mapped[str] = mapped_column(String(16), default="unmanaged", server_default="unmanaged", nullable=False)
    vendor_source: Mapped[str | None] = mapped_column(String(64))
    extra_metadata: Mapped[dict] = mapped_column("metadata", JSON, default=dict, nullable=False)
    services: Mapped[list["Service"]] = relationship(back_populates="host", cascade="all, delete-orphan")
    backups: Mapped[list["ConfigBackup"]] = relationship(back_populates="host", cascade="all, delete-orphan")


class TopologyEdge(TimestampMixin, Base):
    __tablename__ = "topology_edges"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    source_host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    target_host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    relation: Mapped[str] = mapped_column(String(32), default="l3", nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ScanResult(TimestampMixin, Base):
    __tablename__ = "scan_results"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    task_id: Mapped[str | None] = mapped_column(String(32), index=True)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    parsed: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    command_display: Mapped[str] = mapped_column(String(512), default="", nullable=False)


class Service(TimestampMixin, Base):
    __tablename__ = "services"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp", nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    name: Mapped[str | None] = mapped_column(String(128))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(128))
    banner: Mapped[str | None] = mapped_column(Text)
    cpe: Mapped[str | None] = mapped_column(String(512))
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    host: Mapped[Host] = relationship(back_populates="services")
    __table_args__ = (UniqueConstraint("host_id", "port", "protocol", name="uq_service_endpoint"),)


class CVE(TimestampMixin, Base):
    __tablename__ = "cves"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(128))
    epss_score: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    affected_cpe: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    affected_versions: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    fixed_versions: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    reference_urls: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    source_fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CVESource(TimestampMixin, Base):
    """Synchronization state of one CVE data source (freshness is always visible)."""

    __tablename__ = "cve_sources"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_key: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str] = mapped_column(String(32), default="never", nullable=False)
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cursor: Mapped[str | None] = mapped_column(String(256))
    items_synced: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class Finding(TimestampMixin, Base):
    """A vulnerability finding. status must reflect actual verification evidence."""

    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    service_id: Mapped[str | None] = mapped_column(ForeignKey("services.id", ondelete="SET NULL"))
    cve_id: Mapped[str | None] = mapped_column(ForeignKey("cves.cve_id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    epss_score: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # potential | confirmed | unverified | false_positive | accepted_risk | remediated
    status: Mapped[str] = mapped_column(String(32), default="potential", nullable=False)
    detected_version: Mapped[str | None] = mapped_column(String(128))
    affected_versions: Mapped[str | None] = mapped_column(String(512))
    source: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    recommended_fix: Mapped[str] = mapped_column(Text, default="", nullable=False)
    verified_by: Mapped[str | None] = mapped_column(String(64))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cve: Mapped[CVE | None] = relationship()


class ConfigBackup(TimestampMixin, Base):
    __tablename__ = "config_backups"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    vendor_adapter: Mapped[str] = mapped_column(String(64), nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    config_type: Mapped[str] = mapped_column(String(64), default="running-config", nullable=False)
    encrypted_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ok", nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    collected_by: Mapped[str | None] = mapped_column(String(64))
    host: Mapped[Host] = relationship(back_populates="backups")
    diffs: Mapped[list["ConfigDiff"]] = relationship(
        back_populates="backup",
        foreign_keys="[ConfigDiff.backup_id]",
        cascade="all, delete-orphan",
    )


class ConfigDiff(TimestampMixin, Base):
    __tablename__ = "config_diffs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    backup_id: Mapped[str] = mapped_column(ForeignKey("config_backups.id", ondelete="CASCADE"), nullable=False)
    previous_backup_id: Mapped[str | None] = mapped_column(ForeignKey("config_backups.id", ondelete="SET NULL"))
    unified_diff: Mapped[str] = mapped_column(Text, default="", nullable=False)
    added_lines: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    removed_lines: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    anomalies: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    backup: Mapped[ConfigBackup] = relationship(back_populates="diffs", foreign_keys=[backup_id])


class MonitorSample(TimestampMixin, Base):
    __tablename__ = "monitor_samples"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    reachable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    packet_loss_pct: Mapped[float | None] = mapped_column(Float)
    method: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class Alert(TimestampMixin, Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"), index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # info | low | medium | high | critical
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="general", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class Task(TimestampMixin, Base):
    __tablename__ = "tasks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    agent: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[str | None] = mapped_column(String(64))
    trace_id: Mapped[str] = mapped_column(String(32), default=new_id, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    events: Mapped[list["TaskEvent"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    runs: Mapped[list["AgentRun"]] = relationship(back_populates="task", cascade="all, delete-orphan")


class AgentRun(Base):
    """Traceable per-agent execution record linked to a task."""

    __tablename__ = "agent_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    trace_id: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    input_payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    output: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    task: Mapped[Task] = relationship(back_populates="runs")


class TaskEvent(Base):
    __tablename__ = "task_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False)
    level: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    task: Mapped[Task] = relationship(back_populates="events")


class ApprovalRequest(TimestampMixin, Base):
    __tablename__ = "approval_requests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    requested_by: Mapped[str | None] = mapped_column(String(64))
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Recommendation(TimestampMixin, Base):
    __tablename__ = "recommendations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    risk: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    priority: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    solution: Mapped[str] = mapped_column(Text, default="", nullable=False)
    technical_procedure: Mapped[str] = mapped_column(Text, default="", nullable=False)
    potential_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    rollback_procedure: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sources: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(64))


class AttackPath(TimestampMixin, Base):
    """Red Team hypothesis mapped to a Blue Team detection expectation (Purple Team)."""

    __tablename__ = "attack_paths"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str | None] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    technique: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    detection_expected: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # detected | missed | not_tested
    purple_result: Mapped[str] = mapped_column(String(32), default="not_tested", nullable=False)
    steps: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    hypothesis: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class SecurityIncident(TimestampMixin, Base):
    """Qualified incident: lifecycle, assignee, linked alerts and timeline."""

    __tablename__ = "security_incidents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # info | low | medium | high | critical
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    # new | investigating | contained | resolved | closed | false_positive
    status: Mapped[str] = mapped_column(String(16), default="new", nullable=False)
    assignee: Mapped[str | None] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    host_id: Mapped[str | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    alert_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    timeline: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    resolution: Mapped[str] = mapped_column(Text, default="", nullable=False)


class SecurityEvent(Base):
    """Normalized event parsed from ingested logs (source keeps its provenance)."""

    __tablename__ = "security_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    source: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), default="generic", nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    username: Mapped[str | None] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    raw: Mapped[str] = mapped_column(Text, default="", nullable=False)
    parsed: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class SecurityCampaign(TimestampMixin, Base):
    """Authorized Red Team campaign. Intrusive levels require explicit approval."""

    __tablename__ = "security_campaigns"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    objective: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # R1 recon | R2 assessment (R3/R4 refused: require an isolated lab, not implemented)
    level: Mapped[str] = mapped_column(String(8), default="R1", nullable=False)
    authorized_scope: Mapped[str] = mapped_column(String(128), nullable=False)
    target_assets: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    allowed_tools: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="low", nullable=False)
    # pending | approved | rejected
    approval_status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    # draft | running | suspended | stopped | completed | failed
    execution_status: Mapped[str] = mapped_column(String(16), default="draft", nullable=False)
    owner_id: Mapped[str | None] = mapped_column(String(64))
    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    results: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    report_id: Mapped[str | None] = mapped_column(String(32))


class Baseline(TimestampMixin, Base):
    """Inventory baseline used to alert on any new host or port."""

    __tablename__ = "baselines"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    label: Mapped[str] = mapped_column(String(64), default="default", nullable=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64))


class DeviceObservation(Base):
    """One dated observation of a device by one discovery source (proof kept)."""

    __tablename__ = "device_observations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    job_id: Mapped[str | None] = mapped_column(String(32))


class CredentialStore(TimestampMixin, Base):
    """Encrypted credential material (Fernet). The payload is NEVER returned by the API."""

    __tablename__ = "credential_store"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # ssh_key | snmp_v3 | https_token | winrm_password
    encrypted_payload: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(64))


class DeviceConnection(TimestampMixin, Base):
    """Management connection profile for one device (no secret stored here)."""

    __tablename__ = "device_connections"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    credential_ref: Mapped[str | None] = mapped_column(ForeignKey("credential_store.id", ondelete="SET NULL"))
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)  # host/port/username/base_url only
    # untested | reachable | authenticated | failed
    status: Mapped[str] = mapped_column(String(16), default="untested", nullable=False)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(Text, default="", nullable=False)


class DeviceInterface(Base):
    """Network interface observed on a device (source and date kept)."""

    __tablename__ = "device_interfaces"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    mac: Mapped[str | None] = mapped_column(String(32))
    ip_addresses: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    vlan: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    source: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (UniqueConstraint("host_id", "name", name="uq_device_interface"),)


class DeviceIdentificationHistory(Base):
    """Every identification run is kept with its evidence and confidence."""

    __tablename__ = "device_identification_history"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    identified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    device_type: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    os_guess: Mapped[str | None] = mapped_column(String(64))
    vendor: Mapped[str | None] = mapped_column(String(128))
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64))


class DeviceDiscoverySource(Base):
    """Per-device, per-source counters and first/last observation dates."""

    __tablename__ = "device_discovery_sources"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    first_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    observations_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    __table_args__ = (UniqueConstraint("host_id", "source", name="uq_device_source"),)


class NetworkDiscoveryJob(TimestampMixin, Base):
    """Persistent discovery job with progress and cooperative cancellation."""

    __tablename__ = "network_discovery_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    target_cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual", nullable=False)
    scopes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    interface: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    methods: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    exclusions: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    # queued | running | completed | cancelled | failed
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False, index=True)
    progress: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_by: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str] = mapped_column(Text, default="", nullable=False)


class GraphNode(Base):
    """Node of the security knowledge graph (relational, lightweight)."""

    __tablename__ = "graph_nodes"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    ref_id: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (UniqueConstraint("kind", "ref_id", name="uq_graph_node"),)


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    source_id: Mapped[str] = mapped_column(ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False, index=True)
    relation: Mapped[str] = mapped_column(String(48), nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (UniqueConstraint("source_id", "target_id", "relation", name="uq_graph_edge"),)


class PatchCandidate(TimestampMixin, Base):
    """Identified missing update, planned then approved and verified by a human."""

    __tablename__ = "patch_candidates"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    service_id: Mapped[str | None] = mapped_column(ForeignKey("services.id", ondelete="SET NULL"))
    product: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    current_version: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    fixed_version: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    cve_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    upgrade_risk: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    dependencies: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    # identified | planned | approved | applied | verified | rejected
    status: Mapped[str] = mapped_column(String(24), default="identified", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)


class AttackSurfaceFinding(TimestampMixin, Base):
    """Observed exposure with a reduction proposal (never auto-applied)."""

    __tablename__ = "attack_surface_findings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(48), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # open | mitigated | accepted_risk | false_positive
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)


class SecurityPostureSnapshot(Base):
    """Point-in-time posture measurement with explicit coverage limits."""

    __tablename__ = "security_posture_snapshots"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    global_score: Mapped[float | None] = mapped_column(Float)
    sub_scores: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    coverage: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    weak_points: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    priorities: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    evaluated_by: Mapped[str | None] = mapped_column(String(64))


class SBOM(TimestampMixin, Base):
    """Imported software bill of materials (CycloneDX or SPDX, JSON)."""

    __tablename__ = "sboms"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host_id: Mapped[str | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    spec_version: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    source: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    components_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    imported_by: Mapped[str | None] = mapped_column(String(64))
    components: Mapped[list["SoftwareComponent"]] = relationship(back_populates="sbom", cascade="all, delete-orphan")


class SoftwareComponent(TimestampMixin, Base):
    __tablename__ = "software_components"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)
    supplier: Mapped[str | None] = mapped_column(String(255))
    purl: Mapped[str | None] = mapped_column(String(512))
    cpe: Mapped[str | None] = mapped_column(String(512))
    license: Mapped[str | None] = mapped_column(String(255))
    component_type: Mapped[str] = mapped_column(String(64), default="library", nullable=False)
    depends_on: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    sbom: Mapped[SBOM] = relationship(back_populates="components")
    __table_args__ = (UniqueConstraint("sbom_id", "name", "version", name="uq_sbom_component"),)


class SBOMFinding(Base):
    __tablename__ = "sbom_findings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True)
    component_id: Mapped[str] = mapped_column(ForeignKey("software_components.id", ondelete="CASCADE"), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(32), nullable=False)  # vulnerable | patch_available
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RemediationPlan(TimestampMixin, Base):
    """Sourced remediation plan: proposed, approved by a human, then verified."""

    __tablename__ = "remediation_plans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    host_id: Mapped[str | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"))
    recommendation_id: Mapped[str | None] = mapped_column(ForeignKey("recommendations.id", ondelete="SET NULL"))
    # draft | pending_approval | approved | rejected | executing | verifying | completed | failed
    status: Mapped[str] = mapped_column(String(24), default="draft", nullable=False, index=True)
    priority: Mapped[str] = mapped_column(String(8), default="")
    problem: Mapped[str] = mapped_column(Text, default="", nullable=False)
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recommended_solution: Mapped[str] = mapped_column(Text, default="", nullable=False)
    official_source: Mapped[str] = mapped_column(Text, default="", nullable=False)
    potential_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    regression_risk: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    prerequisites: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    rollback_procedure: Mapped[str] = mapped_column(Text, default="", nullable=False)
    validation_method: Mapped[str] = mapped_column(Text, default="", nullable=False)
    commands_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approval_id: Mapped[str | None] = mapped_column(String(32))
    created_by: Mapped[str | None] = mapped_column(String(64))


class RemediationExecution(Base):
    __tablename__ = "remediation_executions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    plan_id: Mapped[str] = mapped_column(ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="running", nullable=False)
    backup_id: Mapped[str | None] = mapped_column(String(32))
    output_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class VerificationResult(Base):
    __tablename__ = "verification_results"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    plan_id: Mapped[str] = mapped_column(ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    verified_by: Mapped[str | None] = mapped_column(String(64))


class ScheduledJob(TimestampMixin, Base):
    """Persistent automation job executed by the in-process scheduler."""

    __tablename__ = "scheduled_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str | None] = mapped_column(String(64))
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_runs: Mapped[int | None] = mapped_column(Integer)
    runs_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    last_result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Consolidation (Phase 6): priority queue, dependencies, recurrence and safe recovery.
    priority: Mapped[str] = mapped_column(String(8), default="NORMAL", server_default="NORMAL", nullable=False)
    depends_on: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    mode: Mapped[str] = mapped_column(String(12), default="recurring", server_default="recurring", nullable=False)  # now|later|scheduled|recurring|event
    run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    paused: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False)
    retry_policy: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    retries: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    last_error: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), default="", server_default="", nullable=False, index=True)
    created_by: Mapped[str | None] = mapped_column(String(64))


class Mission(TimestampMixin, Base):
    """Top-level orchestrated mission (multi-task plan, persistent state)."""

    __tablename__ = "missions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    objective: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scope: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False)
    engine: Mapped[str] = mapped_column(String(16), default="python", nullable=False)
    engine_reason: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="low", nullable=False)
    owner_id: Mapped[str | None] = mapped_column(String(64))
    plan: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tasks: Mapped[list["MissionTask"]] = relationship(back_populates="mission", cascade="all, delete-orphan")
    checkpoints: Mapped[list["MissionCheckpoint"]] = relationship(back_populates="mission", cascade="all, delete-orphan")


class MissionTask(TimestampMixin, Base):
    """A planned unit of work for one agent, with dependencies and retries."""

    __tablename__ = "mission_tasks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    mission_id: Mapped[str] = mapped_column(ForeignKey("missions.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    depends_on: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    # PENDING | READY | RUNNING | COMPLETED | FAILED | CANCELLED | SKIPPED
    status: Mapped[str] = mapped_column(String(16), default="PENDING", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    approval_id: Mapped[str | None] = mapped_column(String(32))
    task_input: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mission: Mapped[Mission] = relationship(back_populates="tasks")


class MissionCheckpoint(Base):
    """Persisted mission state so a backend restart never loses resumable work."""

    __tablename__ = "mission_checkpoints"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    mission_id: Mapped[str] = mapped_column(ForeignKey("missions.id", ondelete="CASCADE"), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(32))
    engine: Mapped[str] = mapped_column(String(16), default="python", nullable=False)
    state: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    mission: Mapped[Mission] = relationship(back_populates="checkpoints")


class AgentMessageRecord(Base):
    """Structured agent message persisted for traceability (data-only payloads)."""

    __tablename__ = "agent_messages"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    mission_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(32))
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event: Mapped[str] = mapped_column(String(48), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class PrivilegeRequest(TimestampMixin, Base):
    """A request for elevated privileges: metadata and decision only, never a secret."""

    __tablename__ = "privilege_requests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_id: Mapped[str | None] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(1), default="A", nullable=False)
    required_permission: Mapped[str | None] = mapped_column(String(32))
    approval_id: Mapped[str | None] = mapped_column(String(32))
    method: Mapped[str] = mapped_column(String(16), default="none", nullable=False)  # polkit | terminal | none
    # awaiting_local_auth | denied | no_privilege_needed
    # ("granted" is only ever written by a local helper, never by the web API)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(32), default="", nullable=False)


class PrivilegeSession(TimestampMixin, Base):
    """Temporary privilege authorization metadata - no password, no token, no key."""

    __tablename__ = "privilege_sessions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    scope: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    operation_fingerprint: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    granted_by: Mapped[str] = mapped_column(String(32), default="local-helper", nullable=False)


class AgentLifecycleState(TimestampMixin, Base):
    """Persisted global agent lifecycle (survives a server reload)."""

    __tablename__ = "agent_lifecycle_state"
    id: Mapped[str] = mapped_column(String(16), primary_key=True, default="global")
    # STOPPED | STARTING | RUNNING | STOPPING | FAILED
    state: Mapped[str] = mapped_column(String(16), default="RUNNING", server_default="RUNNING", nullable=False)
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    started_by: Mapped[str | None] = mapped_column(String(64))


class ToolHealthCheck(Base):
    """History of real tool availability checks (bounded retention)."""

    __tablename__ = "tool_health_checks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    # available | unavailable | incompatible | disabled
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str | None] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ToolState(TimestampMixin, Base):
    """Administrator-controlled enable/disable state of a whitelisted tool."""

    __tablename__ = "tool_states"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tool: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(64))


class UserPreference(TimestampMixin, Base):
    """Assistant preferences per user (never used to grant permissions)."""

    __tablename__ = "user_preferences"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    key: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    __table_args__ = (UniqueConstraint("user_id", "key", name="uq_user_preference"),)


class ProviderSetting(TimestampMixin, Base):
    """Encrypted AI provider credentials/settings managed from the UI.

    The API key is stored Fernet-encrypted and is NEVER returned by any endpoint.
    """

    __tablename__ = "provider_settings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    provider: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    api_key_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    base_url: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(64))


class AIEvaluationRun(Base):
    """One measured AI quality evaluation (deterministic, no provider call)."""

    __tablename__ = "ai_evaluation_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    cases_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    failures: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(64))


class AILearningProposal(TimestampMixin, Base):
    """Controlled learning: a proposal only - never an automatic change."""

    __tablename__ = "ai_learning_proposals"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    # proposed | approved | rejected
    status: Mapped[str] = mapped_column(String(16), default="proposed", nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[str | None] = mapped_column(String(64))
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)


class ConversationMessage(Base):
    """Conversation memory: bounded chat history per conversation (text only)."""

    __tablename__ = "conversation_messages"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    conversation_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    user_id: Mapped[str | None] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(16), nullable=False)  # user | assistant
    content: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    model: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    sources: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class KnowledgeDocument(TimestampMixin, Base):
    __tablename__ = "knowledge_documents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    source: Mapped[str] = mapped_column(String(256), nullable=False)
    doc_type: Mapped[str] = mapped_column(String(64), default="documentation", nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(String(32), default="1", nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), default="", server_default="", nullable=False)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    superseded_by: Mapped[str | None] = mapped_column(String(32))
    chunks: Mapped[list["KnowledgeChunk"]] = relationship(back_populates="document", cascade="all, delete-orphan")


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    document_id: Mapped[str] = mapped_column(ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    document: Mapped[KnowledgeDocument] = relationship(back_populates="chunks")


class Report(TimestampMixin, Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), default="audit", nullable=False)
    format: Mapped[str] = mapped_column(String(16), default="html", nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    generated_by: Mapped[str | None] = mapped_column(String(64))


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ToolInvocation(Base):
    __tablename__ = "tool_invocations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    args_display: Mapped[str] = mapped_column(String(512), nullable=False)
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    duration_ms: Mapped[float | None] = mapped_column(Float)
    return_code: Mapped[int | None] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actor: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
