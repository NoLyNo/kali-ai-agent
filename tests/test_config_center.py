"""Phase 5: configuration versioning, integrity proofs and post-restore verification."""

from __future__ import annotations

from backend.core.config import BACKUP_DIR, get_settings
from backend.database.base import get_session_factory
from backend.network.topology import upsert_host


def _loopback_host() -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        return host.id
    finally:
        db.close()


def _seed(name: str, text: str) -> str:
    seeds = BACKUP_DIR / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    (seeds / name).write_text(text, encoding="utf-8")
    return name


def test_config_versions_and_integrity_proof(client, auth_headers):
    from backend.database.models import ConfigBackup

    host_id = _loopback_host()
    f1 = _seed("cc_v1.conf", "hostname cc\nservice password-encryption\n")
    f2 = _seed("cc_v2.conf", "hostname cc\nservice password-encryption\nntp server 10.0.0.1\n")
    b1 = client.post("/api/v1/backups", json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": f1}, headers=auth_headers)
    assert b1.status_code == 200, b1.text
    b2 = client.post("/api/v1/backups", json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": f2}, headers=auth_headers)
    assert b2.status_code == 200, b2.text

    versions = client.get(f"/api/v1/backups/hosts/{host_id}/versions", headers=auth_headers)
    assert versions.status_code == 200, versions.text
    body = versions.json()
    assert body["versions_ok"] >= 2
    latest = body["versions"][0]
    assert latest["version"] >= 2  # most recent first
    assert latest["diff"]["added_lines"] >= 1

    integrity = client.get(f"/api/v1/backups/{b2.json()['backup_id']}/integrity", headers=auth_headers).json()
    assert integrity["integrity"] == "ok"
    assert integrity["actual_sha256"] == integrity["expected_sha256"]

    # Tamper with the encrypted file: the proof must fail, never silently report ok.
    db = get_session_factory()()
    try:
        backup = db.get(ConfigBackup, b2.json()["backup_id"])
        path = BACKUP_DIR / backup.encrypted_path
        original = path.read_bytes()
        path.write_bytes(original[:-8] + b"00000000")
        try:
            tampered = client.get(f"/api/v1/backups/{backup.id}/integrity", headers=auth_headers).json()
        finally:
            path.write_bytes(original)
    finally:
        db.close()
    assert tampered["integrity"] in {"mismatch", "decryption_failed"}


def test_restore_requires_approval_then_verification(client, auth_headers, monkeypatch):
    from backend.security.policy import policy_guard

    host_id = _loopback_host()
    f = _seed("cc_restore.conf", "hostname restore\n")
    created = client.post("/api/v1/backups", json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": f}, headers=auth_headers).json()
    backup_id = created["backup_id"]

    # In audit mode the restore request is refused (remediation required).
    refused = client.post(f"/api/v1/backups/{backup_id}/restore", json={"backup_id": backup_id, "justification": "Test sans droits de remédiation"}, headers=auth_headers)
    assert refused.status_code == 403, refused.text

    monkeypatch.setenv("OPERATION_MODE", "remediation")
    get_settings.cache_clear()
    policy_guard.settings = get_settings()
    try:
        requested = client.post(
            f"/api/v1/backups/{backup_id}/restore",
            json={"backup_id": backup_id, "justification": "Restauration de test validée par procédure"},
            headers=auth_headers,
        )
        assert requested.status_code == 200, requested.text
        approval_id = requested.json()["approval_id"]

        # Cannot verify before approval.
        early = client.post(f"/api/v1/backups/{backup_id}/verify-restore", json={"approval_id": approval_id}, headers=auth_headers)
        assert early.status_code == 403

        decided = client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            json={"decision": "approve", "justification": "Approuvé par administrateur de test"},
            headers=auth_headers,
        )
        assert decided.status_code == 200, decided.text
        assert decided.json()["restore"]["status"] == "prepared"

        verified = client.post(f"/api/v1/backups/{backup_id}/verify-restore", json={"approval_id": approval_id}, headers=auth_headers)
        assert verified.status_code == 200, verified.text
        body = verified.json()
        assert body["staged_file"]["staged"] is True
        assert body["staged_file"]["matches_backup"] is True
        assert body["fresh_collection"]["status"] in {"unavailable", "failed", "error", "ok"}
    finally:
        # Restore the suite's audit mode explicitly (deleting the var would fall back
        # to the observation default and break later tests).
        monkeypatch.setenv("OPERATION_MODE", "audit")
        get_settings.cache_clear()
        policy_guard.settings = get_settings()
