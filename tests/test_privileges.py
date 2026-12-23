"""Kali modules Phase 5: privilege manager (metadata only, never secrets)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.database.base import get_session_factory
from backend.database.models import PrivilegeSession
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_status_and_methods_are_honest(client, auth_headers):
    status = client.get("/api/v1/privileges/status", headers=auth_headers).json()
    assert status["web_authentication_possible"] is False
    assert {m["method"] for m in status["methods"]} == {"polkit", "terminal"}
    polkit = next(m for m in status["methods"] if m["method"] == "polkit")
    terminal = next(m for m in status["methods"] if m["method"] == "terminal")
    assert terminal["available"] is False
    assert terminal["reason"]
    if not polkit["available"]:
        assert polkit["reason"]
    methods = client.get("/api/v1/privileges/methods", headers=auth_headers).json()
    assert all(m["web_can_authenticate"] is False for m in methods["methods"])


def test_low_risk_operation_needs_no_privilege(client, auth_headers):
    body = client.post(
        "/api/v1/privileges/request",
        json={"operation": "inventory_read", "tool_id": "local_host_inventory", "justification": "lecture d'inventaire"},
        headers=auth_headers,
    ).json()
    assert body["status"] == "no_privilege_needed"
    assert body["method"] == "none"
    assert body["requires_privilege"] is False


def test_privileged_request_never_grants_a_session_from_the_web(client, auth_headers):
    body = client.post(
        "/api/v1/privileges/request",
        json={"operation": "capture", "tool_id": "tshark", "justification": "capture courte en supervision"},
        headers=auth_headers,
    ).json()
    assert body["requires_privilege"] is True
    assert body["status"] in {"awaiting_local_auth", "denied"}
    assert body["status"] != "granted"
    if body["method"] == "polkit":
        assert body["status"] == "awaiting_local_auth"
        assert "local" in body["next_step"].lower()
    else:
        assert "aucune méthode" in body["reason"].lower()


def test_sensitive_operation_without_approval_is_denied(client, auth_headers):
    body = client.post(
        "/api/v1/privileges/request",
        json={"operation": "restore_config", "justification": "test sans approbation"},
        headers=auth_headers,
    ).json()
    assert body["status"] == "denied"
    assert body["authorization"]["requires_approval"] is True


def test_revoke_requires_admin_and_revokes_metadata_session(client, auth_headers):
    db = get_session_factory()()
    try:
        session = PrivilegeSession(
            username="admin",
            method="polkit",
            scope="test",
            operation_fingerprint="abc",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        db.add(session)
        db.commit()
        db.refresh(session)
        session_id = session.id
    finally:
        db.close()

    create_user("viewer_priv", "viewer")
    viewer = _auth(client, "viewer_priv", "ViewerPassword123!")
    assert client.post(f"/api/v1/privileges/revoke/{session_id}", headers=viewer).status_code == 403

    revoked = client.post(f"/api/v1/privileges/revoke/{session_id}", headers=auth_headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked"] is True
    history = client.get("/api/v1/privileges/history", headers=auth_headers).json()
    assert any(s["id"] == session_id and s["revoked"] for s in history["sessions"])
    assert history["requests"]
    assert "aucun secret" in history["note"].lower()


def test_sudoers_recommendation_is_never_applied(client, auth_headers):
    body = client.get("/api/v1/privileges/sudoers-recommendation", headers=auth_headers).json()
    assert body["applied"] is False
    forbidden = " ".join(body["forbidden_examples"])
    assert "NOPASSWD: ALL" in forbidden
    assert "/bin/bash" in forbidden
    assert "kali-ai-exec" in body["recommended_helper"]
