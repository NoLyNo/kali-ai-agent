"""Configuration versioning, integrity proofs and post-restore verification."""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy.orm import Session

from backend.backups.service import BackupService
from backend.core.config import BACKUP_DIR
from backend.core.errors import Forbidden, NotFound
from backend.database.models import ApprovalRequest, ConfigBackup, ConfigDiff, Host
from backend.security.audit import record_audit
from backend.security.secrets import read_encrypted


def host_versions(db: Session, host_id: str, limit: int = 100) -> dict[str, Any]:
    """Version history for one host (failed collections are listed but not numbered)."""
    host = db.get(Host, host_id)
    if host is None:
        raise NotFound("Host not found", {"host_id": host_id})
    backups = (
        db.query(ConfigBackup)
        .filter(ConfigBackup.host_id == host_id)
        .order_by(ConfigBackup.created_at.asc())
        .limit(limit)
        .all()
    )
    versions = []
    version_no = 0
    for backup in backups:
        if backup.status == "ok":
            version_no += 1
        diffs = db.query(ConfigDiff).filter(ConfigDiff.backup_id == backup.id).all()
        versions.append(
            {
                "version": version_no if backup.status == "ok" else None,
                "backup_id": backup.id,
                "created_at": backup.created_at,
                "status": backup.status,
                "sha256": backup.sha256,
                "byte_size": backup.byte_size,
                "vendor_adapter": backup.vendor_adapter,
                "protocol": backup.protocol,
                "config_type": backup.config_type,
                "error": backup.error,
                "diff": (
                    {
                        "added_lines": sum(d.added_lines for d in diffs),
                        "removed_lines": sum(d.removed_lines for d in diffs),
                        "anomalies": sum(len(d.anomalies or []) for d in diffs),
                    }
                    if diffs
                    else None
                ),
            }
        )
    versions.reverse()
    return {
        "host_id": host.id,
        "ip": host.ip,
        "vendor": host.vendor,
        "versions_ok": version_no,
        "collections": len(versions),
        "versions": versions,
    }


def verify_backup_integrity(db: Session, backup_id: str) -> dict[str, Any]:
    """Decrypt the stored backup and prove its SHA-256 matches the recorded one."""
    backup = db.get(ConfigBackup, backup_id)
    if backup is None:
        raise NotFound("Backup not found", {"backup_id": backup_id})
    base = {
        "backup_id": backup.id,
        "expected_sha256": backup.sha256,
        "recorded_size": backup.byte_size,
    }
    if backup.status != "ok" or not backup.encrypted_path:
        return {**base, "integrity": "not_applicable", "reason": "Sauvegarde en échec : aucun contenu chiffré à vérifier."}
    path = BACKUP_DIR / backup.encrypted_path
    if not path.is_file():
        return {**base, "integrity": "missing_file", "reason": f"Fichier chiffré introuvable : {backup.encrypted_path}"}
    try:
        plaintext = read_encrypted(path)
    except ValueError as exc:
        return {**base, "integrity": "decryption_failed", "reason": str(exc)[:300]}
    actual = hashlib.sha256(plaintext).hexdigest()
    return {
        **base,
        "integrity": "ok" if actual == backup.sha256 else "mismatch",
        "actual_sha256": actual,
        "actual_size": len(plaintext),
    }


def verify_restore(db: Session, backup_id: str, approval_id: str, username: str | None, port: int, actor: str) -> dict[str, Any]:
    """Check the prepared restore file against the backup, then optionally re-collect."""
    request = db.get(ApprovalRequest, approval_id)
    if request is None or request.action_type != "restore_config" or request.target_id != backup_id:
        raise Forbidden("Approved restore request required for this backup", {"approval_id": approval_id})
    if request.status != "approved":
        raise Forbidden("Restore request is not approved", {"status": request.status})
    backup = db.get(ConfigBackup, backup_id)
    if backup is None:
        raise NotFound("Backup not found", {"backup_id": backup_id})

    staged = BACKUP_DIR / "restore_staging" / f"{backup.host_id}_{backup.id}.cfg"
    staged_result: dict[str, Any]
    if not staged.is_file():
        staged_result = {"staged": False, "note": "Aucun fichier préparé : approuvez la demande de restauration d'abord."}
    else:
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        staged_result = {"staged": True, "matches_backup": digest == backup.sha256, "staged_sha256": digest, "expected_sha256": backup.sha256}

    fresh: dict[str, Any]
    import os

    host = db.get(Host, backup.host_id)
    if host is None:
        fresh = {"status": "unavailable", "reason": "Hôte inconnu en base."}
    elif not (os.environ.get("BACKUP_SSH_KEY") and username):
        fresh = {"status": "unavailable", "reason": "Re-collecte SSH impossible : BACKUP_SSH_KEY ou utilisateur explicite non fourni."}
    else:
        outcome = BackupService().collect(
            db,
            host_id=host.id,
            vendor=backup.vendor_adapter,
            protocol="ssh",
            username=username or "",
            config_type=backup.config_type,
            port=port,
            actor=actor,
        )
        if outcome.get("status") == "ok":
            fresh = {
                "status": "ok",
                "new_backup_id": outcome["backup_id"],
                "matches_restored": outcome["sha256"] == backup.sha256,
                "diff": outcome.get("diff"),
            }
        else:
            fresh = {"status": outcome.get("status", "error"), "reason": outcome.get("error", "")[:300]}

    record_audit(db, actor, "backup.verify_restore", backup.id, details={"approval_id": approval_id, "staged_match": staged_result.get("matches_backup")})
    return {
        "backup_id": backup.id,
        "approval_id": approval_id,
        "staged_file": staged_result,
        "fresh_collection": fresh,
        "note": "La re-collecte SSH exige BACKUP_SSH_KEY, un utilisateur explicite et un équipement joignable.",
    }
