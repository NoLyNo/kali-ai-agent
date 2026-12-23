"""Kali modules Phase 3: deterministic hybrid authorization A/B/C/D."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import ApprovalRequest
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _approval(target_id: str, fingerprint: str | None, status: str = "approved") -> str:
    db = get_session_factory()()
    try:
        request = ApprovalRequest(
            action_type="operation",
            target_type="operation",
            target_id=target_id,
            justification="Test d'intégrité d'approbation",
            payload={"fingerprint": fingerprint} if fingerprint else {},
            status=status,
            requested_by="admin",
            decided_by="admin",
        )
        db.add(request)
        db.commit()
        db.refresh(request)
        return request.id
    finally:
        db.close()


def _evaluate(client, headers, **payload) -> dict:
    res = client.post("/api/v1/authorization/evaluate", json=payload, headers=headers)
    assert res.status_code == 200, res.text
    return res.json()


def test_level_a_low_risk_read(client, auth_headers):
    body = _evaluate(client, auth_headers, operation="inventory_read", tool_id="local_host_inventory")
    assert body["category"] == "A"
    assert body["allowed"] is True
    assert body["requires_approval"] is False
    assert body["operation_fingerprint"]


def test_level_b_controlled_scan_and_rbac(client, auth_headers):
    allowed = _evaluate(client, auth_headers, operation="scan", tool_id="local_tcp_probe", target="127.0.0.1")
    assert allowed["category"] == "B"
    assert allowed["allowed"] is True

    create_user("viewer_authz", "viewer")
    viewer = _auth(client, "viewer_authz", "ViewerPassword123!")
    denied = _evaluate(client, viewer, operation="scan", tool_id="local_tcp_probe", target="127.0.0.1")
    # A valid session is not an authorization.
    assert denied["category"] == "B"
    assert denied["allowed"] is False
    assert "scan" in denied["reason"]

    read = _evaluate(client, viewer, operation="inventory_read", tool_id="local_host_inventory")
    assert read["category"] == "A" and read["allowed"] is True


def test_level_c_requires_matching_approval(client, auth_headers):
    operation = {"operation": "restore_config", "mission_id": "mission-test"}
    no_approval = _evaluate(client, auth_headers, **operation)
    assert no_approval["category"] == "C"
    assert no_approval["allowed"] is False
    assert no_approval["requires_approval"] is True
    fingerprint = no_approval["operation_fingerprint"]

    mismatched = _approval("mission-test", "deadbeefdeadbeefdeadbeefdeadbeef")
    mismatch = _evaluate(client, auth_headers, approval_id=mismatched, **operation)
    assert mismatch["allowed"] is False
    assert "empreinte" in mismatch["reason"]

    pending = _approval("mission-test", fingerprint, status="pending")
    with_pending = _evaluate(client, auth_headers, approval_id=pending, **operation)
    assert with_pending["allowed"] is False

    valid = _approval("mission-test", fingerprint)
    approved = _evaluate(client, auth_headers, approval_id=valid, **operation)
    assert approved["allowed"] is True
    assert approved["checks"][-1]["check"] == "approbation"


def test_changed_operation_invalidates_approval(client, auth_headers):
    first = _evaluate(client, auth_headers, operation="restore_config", mission_id="mission-a")
    approval = _approval("mission-a", first["operation_fingerprint"])
    # Same approval, different target: the fingerprint no longer matches.
    changed = _evaluate(client, auth_headers, operation="restore_config", mission_id="mission-b", approval_id=approval)
    assert changed["allowed"] is False
    assert changed["operation_fingerprint"] != first["operation_fingerprint"]


def test_level_d_forbidden(client, auth_headers):
    out_of_scope = _evaluate(client, auth_headers, operation="scan", target="203.0.113.9")
    assert out_of_scope["category"] == "D"
    assert out_of_scope["allowed"] is False
    forbidden = _evaluate(client, auth_headers, operation="root_shell")
    assert forbidden["category"] == "D"
    assert forbidden["allowed"] is False
    assert "interdite" in forbidden["reason"]
