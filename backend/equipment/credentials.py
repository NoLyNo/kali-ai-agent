"""Encrypted credential store for device management.

Only the ciphertext is persisted (Fernet with the existing local key); the API
never returns the payload, and no secret is ever written in logs or ordinary
device records.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict, NotFound, ValidationError
from backend.database.models import CredentialStore
from backend.security.audit import record_audit
from backend.security.secrets import decrypt_bytes, encrypt_bytes

KIND_SCHEMAS: dict[str, dict[str, tuple[str, ...]]] = {
    # kind -> {required fields, optional fields}
    "ssh_key": {"required": (), "optional": ("private_key_path", "known_hosts_path")},
    "snmp_v3": {"required": ("username", "auth_password"), "optional": ("auth_protocol", "priv_password", "priv_protocol", "security_level")},
    "https_token": {"required": ("token",), "optional": ("verify_tls",)},
    "winrm_password": {"required": ("username", "password"), "optional": ("domain", "transport")},
}


def _validate(kind: str, payload: dict[str, Any]) -> None:
    if kind not in KIND_SCHEMAS:
        raise ValidationError("Unknown credential kind", {"kind": kind, "available": sorted(KIND_SCHEMAS)})
    schema = KIND_SCHEMAS[kind]
    missing = [field for field in schema["required"] if not payload.get(field)]
    unknown = sorted(set(payload) - set(schema["required"]) - set(schema["optional"]))
    if missing:
        raise ValidationError("Missing credential fields", {"kind": kind, "missing": missing})
    if unknown:
        raise ValidationError("Unknown credential fields", {"kind": kind, "unknown": unknown})


def store_credential(db: Session, *, name: str, kind: str, payload: dict[str, Any], actor: str) -> dict[str, Any]:
    _validate(kind, payload)
    if db.query(CredentialStore).filter(CredentialStore.name == name).first():
        raise Conflict("Credential name already exists", {"name": name})
    encrypted = encrypt_bytes(json.dumps(payload).encode("utf-8")).decode("utf-8")
    row = CredentialStore(name=name[:64], kind=kind, encrypted_payload=encrypted, created_by=actor)
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(db, actor, "credential.create", row.id, details={"name": row.name, "kind": kind})
    return {"id": row.id, "name": row.name, "kind": row.kind, "created_by": row.created_by}


def resolve_credential(db: Session, credential_id: str) -> dict[str, Any]:
    """Internal use only: returns the decrypted payload."""
    row = db.get(CredentialStore, credential_id)
    if row is None:
        raise NotFound("Credential not found", {"credential_id": credential_id})
    return json.loads(decrypt_bytes(row.encrypted_payload.encode("utf-8")).decode("utf-8"))


def list_credentials(db: Session) -> list[dict[str, Any]]:
    return [
        {"id": row.id, "name": row.name, "kind": row.kind, "created_by": row.created_by, "created_at": row.created_at}
        for row in db.query(CredentialStore).order_by(CredentialStore.created_at.desc()).all()
    ]


def delete_credential(db: Session, credential_id: str, actor: str) -> dict[str, Any]:
    row = db.get(CredentialStore, credential_id)
    if row is None:
        raise NotFound("Credential not found", {"credential_id": credential_id})
    name = row.name
    db.delete(row)
    db.commit()
    record_audit(db, actor, "credential.delete", credential_id, details={"name": name})
    return {"id": credential_id, "deleted": True}
