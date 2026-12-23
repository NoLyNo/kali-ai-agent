"""Device connection profiles: create, list, test and delete (secrets stay in the store)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound, ValidationError
from backend.database.models import CredentialStore, DeviceConnection, Host
from backend.equipment.adapters import build_adapter
from backend.equipment.credentials import resolve_credential, store_credential
from backend.security.audit import record_audit
from backend.security.policy import PolicyGuard

PROTOCOL_CREDENTIAL_KIND = {"ssh": "ssh_key", "snmp_v3": "snmp_v3", "https_rest": "https_token", "winrm": "winrm_password"}
CONFIG_ALLOWED_KEYS = {"username", "port", "base_url", "info_path", "domain", "transport", "verify_tls"}
FORBIDDEN_CONFIG_KEYS = {"password", "token", "secret", "key", "private_key", "auth_password", "priv_password", "community"}


def _connection_view(connection: DeviceConnection) -> dict[str, Any]:
    return {
        "id": connection.id,
        "host_id": connection.host_id,
        "protocol": connection.protocol,
        "config": connection.config,
        "credential_ref": connection.credential_ref,
        "status": connection.status,
        "last_test_at": connection.last_test_at,
        "last_error": connection.last_error,
        "created_at": connection.created_at,
    }


def create_connection(
    db: Session,
    host_id: str,
    *,
    protocol: str,
    config: dict[str, Any],
    credential_payload: dict[str, Any] | None = None,
    credential_name: str | None = None,
    credential_id: str | None = None,
    actor: str = "system",
) -> dict[str, Any]:
    host = db.get(Host, host_id)
    if host is None:
        raise NotFound("Host not found", {"host_id": host_id})
    PolicyGuard().assert_target_authorized(host.ip, db=db)
    if protocol not in PROTOCOL_CREDENTIAL_KIND:
        raise ValidationError("Unknown protocol", {"protocol": protocol, "available": sorted(PROTOCOL_CREDENTIAL_KIND)})

    config = config or {}
    forbidden = FORBIDDEN_CONFIG_KEYS & {str(k).lower() for k in config}
    if forbidden:
        raise ValidationError("Secrets must be stored in the credential store, never in the connection config", {"fields": sorted(forbidden)})
    unknown = sorted(set(config) - CONFIG_ALLOWED_KEYS)
    if unknown:
        raise ValidationError("Unknown connection config fields", {"unknown": unknown, "allowed": sorted(CONFIG_ALLOWED_KEYS)})
    if config.get("base_url"):
        from urllib.parse import urlparse

        parsed = urlparse(str(config["base_url"]))
        if not parsed.hostname:
            raise ValidationError("Invalid base_url", {"base_url": str(config["base_url"])[:120]})
        # The endpoint must stay inside the authorized scope, like any other target.
        PolicyGuard().assert_target_authorized(parsed.hostname, db=db)

    if credential_payload is not None:
        name = credential_name or f"{protocol}-{host.ip}-{int(datetime.now(timezone.utc).timestamp())}"
        stored = store_credential(db, name=name, kind=PROTOCOL_CREDENTIAL_KIND[protocol], payload=credential_payload, actor=actor)
        credential_id = stored["id"]

    if credential_id:
        credential = db.get(CredentialStore, credential_id)
        if credential is None:
            raise NotFound("Credential not found", {"credential_id": credential_id})
        if credential.kind != PROTOCOL_CREDENTIAL_KIND[protocol]:
            raise ValidationError(
                "Credential kind does not match the protocol",
                {"protocol": protocol, "expected_kind": PROTOCOL_CREDENTIAL_KIND[protocol], "credential_kind": credential.kind},
            )

    connection = DeviceConnection(host_id=host.id, protocol=protocol, credential_ref=credential_id, config=config, status="untested")
    db.add(connection)
    db.commit()
    db.refresh(connection)
    record_audit(db, actor, "connection.create", connection.id, details={"protocol": protocol, "credential": bool(credential_id)})
    return _connection_view(connection)


def list_connections(db: Session, host_id: str) -> list[dict[str, Any]]:
    if db.get(Host, host_id) is None:
        raise NotFound("Host not found", {"host_id": host_id})
    rows = db.query(DeviceConnection).filter(DeviceConnection.host_id == host_id).order_by(DeviceConnection.created_at.desc()).all()
    return [_connection_view(row) for row in rows]


def delete_connection(db: Session, host_id: str, connection_id: str, actor: str) -> dict[str, Any]:
    connection = db.get(DeviceConnection, connection_id)
    if connection is None or connection.host_id != host_id:
        raise NotFound("Connection not found", {"connection_id": connection_id})
    db.delete(connection)
    db.commit()
    record_audit(db, actor, "connection.delete", connection_id, details={"host_id": host_id})
    return {"id": connection_id, "deleted": True}


def test_connection(db: Session, host_id: str, connection_id: str, actor: str) -> dict[str, Any]:
    connection = db.get(DeviceConnection, connection_id)
    if connection is None or connection.host_id != host_id:
        raise NotFound("Connection not found", {"connection_id": connection_id})
    host = db.get(Host, connection.host_id)
    if host is None:
        raise NotFound("Host not found", {"host_id": connection.host_id})
    PolicyGuard().assert_target_authorized(host.ip, db=db)

    credential = resolve_credential(db, connection.credential_ref) if connection.credential_ref else None
    config = dict(connection.config or {})
    adapter = build_adapter(connection.protocol, host.ip, config, credential)
    result = adapter.test_connection()

    # Real SNMPv3 probe through the controlled snmp tool when a credential exists.
    if connection.protocol == "snmp_v3" and result["status"] == "reachable" and connection.credential_ref:
        from backend.tools.registry import tool_registry

        probe = tool_registry.execute("snmp", {"target": host.ip, "credential_id": connection.credential_ref}, actor=actor, db=db)
        if probe.status == "ok" and probe.parsed.get("parsed"):
            result = {
                "status": "reachable",
                "authenticated": True,
                "reason": f"SNMPv3 authentifié : {len(probe.parsed['parsed'])} OID(s) système lus",
                "protocol": "snmp_v3",
                "oids": probe.parsed["parsed"],
            }
        else:
            result = {
                "status": "failed" if probe.status in {"ok", "error"} else "unavailable",
                "authenticated": False,
                "reason": (probe.error or "aucune réponse SNMP exploitable")[:300],
                "protocol": "snmp_v3",
            }

    connection.status = "reachable" if result["status"] == "reachable" else ("failed" if result["status"] == "failed" else "untested")
    connection.last_test_at = datetime.now(timezone.utc)
    connection.last_error = "" if result["status"] == "reachable" else str(result.get("reason", ""))[:1000]
    if result.get("authenticated"):
        # Only a real successful authentication may raise this status.
        host.management_status = "authenticated"
    db.commit()
    record_audit(
        db,
        actor,
        "connection.test",
        connection.id,
        details={"protocol": connection.protocol, "status": connection.status, "authenticated": bool(result.get("authenticated"))},
    )
    return {
        "connection_id": connection.id,
        "protocol": connection.protocol,
        "status": connection.status,
        "management_status": host.management_status,
        "result": result,
        "note": "Un port qui répond ne prouve jamais une authentification ; le statut « authenticated » exige un échange réussi.",
    }
