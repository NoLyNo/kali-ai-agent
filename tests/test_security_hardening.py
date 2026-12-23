"""Phase 1 hardening: TOTP/MFA, password policy, security headers, WebSocket auth, migrations."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from tests.helpers import create_user

ROOT = Path(__file__).resolve().parents[1]


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_totp_rfc6238_vector():
    from backend.security.mfa import totp

    # RFC 6238 test vector: secret "12345678901234567890" (base32), T=59, SHA1 -> 94287082
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp(secret, at=59) == "287082"


def test_mfa_full_flow(client):
    from backend.security.mfa import totp
    from backend.security.ratelimit import mfa_limiter

    mfa_limiter.clear()
    create_user("mfa_user", "analyst", "MfaUserPassword123!")
    headers = _auth(client, "mfa_user", "MfaUserPassword123!")

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")

    wrong = client.post("/api/v1/auth/mfa/enable", json={"code": "000000"}, headers=headers)
    assert wrong.status_code == 401
    enable = client.post("/api/v1/auth/mfa/enable", json={"code": totp(secret)}, headers=headers)
    assert enable.status_code == 200, enable.text
    assert enable.json()["mfa_enabled"] is True

    login = client.post("/api/v1/auth/login", json={"username": "mfa_user", "password": "MfaUserPassword123!"})
    body = login.json()
    assert body["mfa_required"] is True
    assert body["access_token"] is None
    assert body["mfa_token"]

    # The short-lived MFA token is not a session token.
    me_with_mfa_token = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['mfa_token']}"})
    assert me_with_mfa_token.status_code == 401

    bad = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": "000000"})
    assert bad.status_code == 401
    good = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": body["mfa_token"], "code": totp(secret)})
    assert good.status_code == 200, good.text
    new_headers = {"Authorization": f"Bearer {good.json()['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=new_headers).json()["mfa_enabled"] is True

    disable = client.post("/api/v1/auth/mfa/disable", json={"code": totp(secret)}, headers=new_headers)
    assert disable.status_code == 200, disable.text
    relogin = client.post("/api/v1/auth/login", json={"username": "mfa_user", "password": "MfaUserPassword123!"})
    assert relogin.json()["access_token"] and relogin.json()["mfa_required"] is False


def test_password_policy_enforced(client, auth_headers):
    weak = client.post(
        "/api/v1/users",
        json={"username": "weakuser", "email": "weak@local.invalid", "password": "short", "role": "viewer"},
        headers=auth_headers,
    )
    assert weak.status_code == 422
    no_digit = client.post(
        "/api/v1/users",
        json={"username": "weakuser2", "email": "weak2@local.invalid", "password": "OnlyLettersLongPassword", "role": "viewer"},
        headers=auth_headers,
    )
    assert no_digit.status_code == 422


def test_security_headers(client):
    res = client.get("/api/v1/health")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]


def test_websocket_accepts_token_as_subprotocol(client, admin_token):
    from backend.core.events import event_bus

    with client.websocket_connect("/ws/events", subprotocols=["bearer", admin_token]) as ws:
        event_bus.emit_sync("test.subprotocol", {"ok": True})
        message = ws.receive_json()
        assert message["type"] == "test.subprotocol"


def test_alembic_migrations_match_models(tmp_path):
    from backend.database.models import Base

    db_path = tmp_path / "migration.db"
    env = {**os.environ, "ALEMBIC_DATABASE_URL": f"sqlite:///{db_path.as_posix()}"}
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stderr
    con = sqlite3.connect(db_path)
    try:
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        con.close()
    expected = set(Base.metadata.tables) | {"alembic_version"}
    assert expected <= tables, sorted(expected - tables)
