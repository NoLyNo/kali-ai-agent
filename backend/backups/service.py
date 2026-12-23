"""Configuration backup lifecycle: collect, encrypt, diff, audit and approval-gated restore."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.backups.adapters import get_adapter
from backend.backups.diff import audit_config_security, compare_configs
from backend.core.config import BACKUP_DIR
from backend.core.errors import Forbidden, NotFound, PolicyDenied, ToolUnavailable
from backend.core.events import event_bus
from backend.core.logging import get_logger
from backend.database.models import ApprovalRequest, ConfigBackup, ConfigDiff, Finding, Host
from backend.security.audit import record_audit
from backend.security.policy import PolicyGuard
from backend.security.secrets import read_encrypted, write_encrypted
from backend.tools.registry import tool_registry

log = get_logger("backups")


class BackupService:
    def __init__(self, guard: PolicyGuard | None = None) -> None:
        self.guard = guard or PolicyGuard()

    def collect(
        self,
        db: Session,
        host_id: str,
        vendor: str = "auto",
        protocol: str = "ssh",
        username: str = "admin",
        config_type: str = "running-config",
        filename: str | None = None,
        port: int = 22,
        actor: str = "system",
    ) -> dict[str, Any]:
        host = db.get(Host, host_id)
        if host is None:
            raise NotFound("Host not found", {"host_id": host_id})
        self.guard.assert_target_authorized(host.ip, db=db)
        adapter = get_adapter(vendor, host.os_guess, None)

        if protocol == "local":
            if not filename:
                raise ToolUnavailable("Local import requires a seed filename in backups/seeds/")
            result = tool_registry.execute("local_config_read", {"filename": filename}, actor=actor, db=db)
        elif protocol == "ssh":
            if username == "admin" and adapter.vendor != "linux_openssh":
                # Explicit username is required for SSH collection; never guess credentials
                raise ToolUnavailable("Explicit SSH username required (not guessed)")
            result = tool_registry.execute(
                "ssh_config_read",
                {"target": host.ip, "username": username, "vendor": adapter.vendor, "config_type": config_type, "port": port},
                actor=actor,
                db=db,
            )
        elif protocol == "snmp":
            result = tool_registry.execute("snmp", {"target": host.ip}, actor=actor, db=db)
            if result.status == "ok" and result.parsed.get("parsed"):
                text = "\n".join(f"{k}: {v}" for k, v in result.parsed["parsed"].items())
                result.parsed["config_text"] = text
                result.status = "ok"
            else:
                result.status = "error"
                result.error = result.error or "SNMP returned no system OIDs"
        else:
            raise Forbidden("Unsupported backup protocol", {"protocol": protocol})

        now = datetime.now(timezone.utc)
        if result.status != "ok" or not result.parsed.get("config_text"):
            backup = ConfigBackup(
                host_id=host.id,
                vendor_adapter=adapter.vendor,
                protocol=protocol,
                config_type=config_type,
                encrypted_path="",
                sha256="",
                byte_size=0,
                status="failed",
                error=result.error[:1000],
                collected_by=actor,
            )
            db.add(backup)
            db.commit()
            db.refresh(backup)
            return {"status": "failed", "error": result.error, "backup_id": backup.id, "tool": result.tool}

        config_text = result.parsed["config_text"]
        rel_path = f"{host.id}/{now.strftime('%Y%m%dT%H%M%S%fZ')}_{uuid.uuid4().hex[:8]}_{adapter.vendor}.enc"
        abs_path = BACKUP_DIR / rel_path
        _, digest = write_encrypted(abs_path, config_text.encode("utf-8"))
        backup = ConfigBackup(
            host_id=host.id,
            vendor_adapter=adapter.vendor,
            protocol=protocol,
            config_type=config_type,
            encrypted_path=rel_path,
            sha256=digest,
            byte_size=len(config_text.encode("utf-8")),
            status="ok",
            collected_by=actor,
        )
        db.add(backup)
        db.commit()
        db.refresh(backup)

        previous = (
            db.query(ConfigBackup)
            .filter(
                ConfigBackup.host_id == host.id,
                ConfigBackup.status == "ok",
                ConfigBackup.id != backup.id,
                ConfigBackup.created_at <= backup.created_at,
            )
            .order_by(ConfigBackup.created_at.desc())
            .first()
        )
        diff_out = None
        if previous:
            prev_text = read_encrypted(BACKUP_DIR / previous.encrypted_path).decode("utf-8")
            diff_out = compare_configs(prev_text, config_text, vendor=adapter.vendor)
            diff_record = ConfigDiff(
                backup_id=backup.id,
                previous_backup_id=previous.id,
                unified_diff=diff_out["unified_diff"],
                added_lines=diff_out["added_lines"],
                removed_lines=diff_out["removed_lines"],
                anomalies=diff_out["anomalies"],
            )
            db.add(diff_record)
            db.commit()

        weak = audit_config_security(config_text, vendor=adapter.vendor)
        for item in weak:
            db.add(
                Finding(
                    host_id=host.id,
                    title=f"Configuration faible ({item['rule']})",
                    description=item["detail"],
                    severity=item["severity"],
                    status="confirmed",
                    source="config_audit",
                    evidence={"proof": item["detail"], "tool": "config_audit", **item["evidence"]},
                    recommended_fix="Corriger le paramètre identifié selon les bonnes pratiques constructeur puis sauvegarder à nouveau.",
                    verified_by=actor,
                    verified_at=now,
                )
            )
        db.commit()
        record_audit(db, actor, "backup.collected", backup.id, details={"host": host.ip, "vendor": adapter.vendor, "sha256": digest})
        payload = {
            "status": "ok",
            "backup_id": backup.id,
            "host_ip": host.ip,
            "vendor": adapter.vendor,
            "sha256": digest,
            "byte_size": backup.byte_size,
            "diff": diff_out,
            "weak_settings": len(weak),
        }
        event_bus.emit_sync("backup.collected", payload)
        return payload

    def request_restore(self, db: Session, backup_id: str, justification: str, actor: str) -> ApprovalRequest:
        if self.guard.mode != "remediation":
            raise PolicyDenied("Restore requires remediation mode", {"mode": self.guard.mode})
        backup = db.get(ConfigBackup, backup_id)
        if backup is None or backup.status != "ok":
            raise NotFound("Valid backup not found", {"backup_id": backup_id})
        self.guard.assert_target_authorized(backup.host.ip, db=db)
        req = ApprovalRequest(
            action_type="restore_config",
            target_type="config_backup",
            target_id=backup_id,
            justification=justification,
            payload={"host_id": backup.host_id, "sha256": backup.sha256, "vendor": backup.vendor_adapter},
            requested_by=actor,
        )
        db.add(req)
        db.commit()
        db.refresh(req)
        record_audit(db, actor, "restore.requested", backup_id, details={"justification": justification})
        return req

    def prepare_restore(self, db: Session, approval_id: str, actor: str) -> dict[str, Any]:
        """Produce a verified, human-approved rollback file. No device write is performed."""
        req = db.get(ApprovalRequest, approval_id)
        if req is None or req.status != "approved" or req.action_type != "restore_config":
            raise Forbidden("Approved restore request required", {"approval_id": approval_id})
        backup = db.get(ConfigBackup, req.target_id)
        if backup is None or backup.status != "ok":
            raise NotFound("Backup not found", {"backup_id": req.target_id})
        plaintext = read_encrypted(BACKUP_DIR / backup.encrypted_path)
        import hashlib

        digest = hashlib.sha256(plaintext).hexdigest()
        if digest != backup.sha256:
            raise Forbidden("Backup integrity check failed", {"expected": backup.sha256, "actual": digest})
        out_path = BACKUP_DIR / "restore_staging" / f"{backup.host_id}_{backup.id}.cfg"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        import os

        fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(plaintext)
        if os.name != "nt":
            os.chmod(out_path, 0o600)
        record_audit(db, actor, "restore.prepared", backup.id, details={"approval_id": approval_id, "file": str(out_path)})
        return {
            "status": "prepared",
            "file": str(out_path),
            "sha256": digest,
            "note": "Fichier de restauration vérifié et préparé. Aucune écriture distante automatique : appliquer manuellement via la procédure de retour arrière validée.",
        }
