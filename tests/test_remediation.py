"""CVE Intelligence Phase 4: sourced plans, approval, controlled execution, verification."""

from __future__ import annotations

import socket

from backend.database.base import get_session_factory
from backend.database.models import CVE, Finding, Recommendation, Service
from backend.network.topology import upsert_host
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _service(db, host_id: str, port: int, state: str) -> Service:
    existing = db.query(Service).filter(Service.host_id == host_id, Service.port == port, Service.protocol == "tcp").first()
    if existing is not None:
        existing.state = state
        db.commit()
        return existing
    service = Service(host_id=host_id, port=port, protocol="tcp", state=state, name="remedi-svc", product="RemediProd", version="1.0")
    db.add(service)
    db.commit()
    db.refresh(service)
    return service


def _finding(port: int, *, with_source: bool = True) -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        service = _service(db, host.id, port, "open")
        cve_id = f"CVE-2099-{port}"
        if db.get(CVE, cve_id) is None:
            db.add(
                CVE(
                    cve_id=cve_id,
                    description="Remediation test",
                    cvss_score=7.0,
                    source="offline_import",
                    reference_urls=["https://vendor.example/advisory"] if with_source else [],
                )
            )
            db.commit()
        finding = Finding(host_id=host.id, service_id=service.id, cve_id=cve_id, title=f"Finding remediation {port}", severity="high", cvss_score=7.0, status="potential", evidence={"confidence": 0.5})
        db.add(finding)
        db.commit()
        db.refresh(finding)
        if with_source:
            db.add(
                Recommendation(
                    finding_id=finding.id,
                    title="Mettre à jour",
                    severity="high",
                    priority="P2",
                    solution="Appliquer le correctif constructeur",
                    technical_procedure="Consulter le bulletin officiel",
                    potential_impact="redémarrage du service",
                    rollback_procedure="restaurer la sauvegarde de configuration",
                    sources=["https://vendor.example/advisory"],
                )
            )
            db.commit()
        return finding.id
    finally:
        db.close()


def test_plan_is_sourced_and_never_invents_commands(client, auth_headers):
    sourced = client.post("/api/v1/remediation/plan", json={"finding_id": _finding(9501)}, headers=auth_headers)
    assert sourced.status_code == 201, sourced.text
    body = sourced.json()
    assert body["status"] == "draft"
    assert body["official_source"].startswith("https://")
    assert body["commands_verified"] is False
    assert "command" not in {key.lower() for key in body}

    unsourced_body = client.post("/api/v1/remediation/plan", json={"finding_id": _finding(9506, with_source=False)}, headers=auth_headers)
    assert unsourced_body.status_code == 201, unsourced_body.text
    assert unsourced_body.json()["official_source"] == ""
    assert "Aucune commande" in unsourced_body.json()["recommended_solution"]


def test_execution_requires_human_approval(client, auth_headers):
    finding_id = _finding(9502)
    plan_id = client.post("/api/v1/remediation/plan", json={"finding_id": finding_id}, headers=auth_headers).json()["id"]
    refused = client.post(f"/api/v1/remediation/{plan_id}/execute", headers=auth_headers)
    assert refused.status_code == 403, refused.text
    approved = client.post(
        f"/api/v1/remediation/{plan_id}/approve",
        json={"decision": "approve", "justification": "Correctif validé en fenêtre de maintenance"},
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    rejected = client.post(
        f"/api/v1/remediation/{plan_id}/approve",
        json={"decision": "reject", "justification": "Déjà décidé"},
        headers=auth_headers,
    )
    assert rejected.status_code == 409


def test_execution_fails_verification_when_service_still_open(client, auth_headers):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        finding_id = _finding(port)
        plan_id = client.post("/api/v1/remediation/plan", json={"finding_id": finding_id}, headers=auth_headers).json()["id"]
        client.post(f"/api/v1/remediation/{plan_id}/approve", json={"decision": "approve", "justification": "Test"}, headers=auth_headers)
        res = client.post(f"/api/v1/remediation/{plan_id}/execute", headers=auth_headers)
        assert res.status_code == 200, res.text
        body = res.json()
        # The service is still listening: verification must fail, never claim success.
        assert body["verification"]["passed"] is False, body
        assert body["plan_status"] == "failed"
        assert body["verification"]["details"]["state"] == "open"
    finally:
        listener.close()


def test_execution_marks_remediated_when_service_closed(client, auth_headers):
    finding_id = _finding(9504)
    db = get_session_factory()()
    try:
        service = db.get(Service, db.get(Finding, finding_id).service_id)
        # The human applied the fix: the service is no longer exposed.
        service.state = "closed"
        db.commit()
    finally:
        db.close()
    plan_id = client.post("/api/v1/remediation/plan", json={"finding_id": finding_id}, headers=auth_headers).json()["id"]
    client.post(f"/api/v1/remediation/{plan_id}/approve", json={"decision": "approve", "justification": "Test"}, headers=auth_headers)
    res = client.post(f"/api/v1/remediation/{plan_id}/execute", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["verification"]["passed"] is True, body
    assert body["plan_status"] == "completed"
    findings = client.get("/api/v1/vulnerabilities", headers=auth_headers).json()
    assert next(f for f in findings if f["id"] == finding_id)["status"] == "remediated"


def test_verify_endpoint_and_rbac(client, auth_headers):
    finding_id = _finding(9505)
    plan_id = client.post("/api/v1/remediation/plan", json={"finding_id": finding_id}, headers=auth_headers).json()["id"]
    verify = client.post(f"/api/v1/remediation/{plan_id}/verify", headers=auth_headers)
    assert verify.status_code == 200, verify.text
    verification = verify.json()["verification"]
    assert verification["method"] == "tcp_probe"
    assert verification["details"]["port"] == 9505
    # Nothing listens on that port: the exposed service is gone, so verification passes.
    assert verification["passed"] is True
    plans = client.get("/api/v1/remediation/plans", headers=auth_headers)
    assert plans.status_code == 200 and len(plans.json()) >= 1

    create_user("viewer_remedi", "viewer")
    viewer = _auth(client, "viewer_remedi", "ViewerPassword123!")
    assert client.post("/api/v1/remediation/plan", json={"finding_id": finding_id}, headers=viewer).status_code == 403
    assert client.get("/api/v1/remediation/plans", headers=viewer).status_code == 200
