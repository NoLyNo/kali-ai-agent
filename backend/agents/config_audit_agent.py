"""4. Configuration Audit Agent."""

from __future__ import annotations
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.backups.service import BackupService
from backend.database.models import ConfigBackup


class ConfigurationAuditAgent(BaseAgent):
    name = "ConfigurationAuditAgent"
    actions = ("backup", "audit_config")
    required_permission = "backup"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        payload = message.payload
        out = BackupService().collect(
            db,
            host_id=str(payload.get("host_id", "")),
            vendor=str(payload.get("vendor", "auto")),
            protocol=str(payload.get("protocol", "ssh")),
            username=str(payload.get("username", "admin")),
            config_type=str(payload.get("config_type", "running-config")),
            filename=payload.get("filename"),
            actor=message.actor,
        )
        if message.action == "audit_config" and out.get("status") == "ok":
            backup = db.get(ConfigBackup, out["backup_id"])
            out["weak_settings"] = out.get("weak_settings", 0)
            out["sha256"] = backup.sha256
        return out
