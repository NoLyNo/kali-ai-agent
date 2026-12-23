"""Security Intelligence: patch candidates, approval and verification."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import CVE, Service
from backend.network.topology import upsert_host
from tests.helpers import create_user


def _service(port: int, product: str, version: str) -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        existing = db.query(Service).filter(Service.host_id == host.id, Service.port == port, Service.protocol == "tcp").first()
        if existing is None:
            db.add(Service(host_id=host.id, port=port, protocol="tcp", state="open", name=product.lower(), product=product, version=version))
        else:
            existing.product = product
            existing.version = version
            existing.state = "open"
        db.commit()
        return host.id
    finally:
        db.close()


def _cve(cve_id: str, product: str, affected: str, fixed: str) -> None:
    db = get_session_factory()()
    try:
        if db.get(CVE, cve_id) is None:
            db.add(
                CVE(
                    cve_id=cve_id,
                    description="patch test",
                    cvss_score=8.0,
                    affected_cpe=[f"cpe:2.3:a:vendor:{product.lower()}:{affected}"],
                    affected_versions=[affected],
                    fixed_versions=[fixed],
                    source="offline_import",
                )
            )
        db.commit()
    finally:
        db.close()


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_identify_creates_candidates_from_real_inventory(client, auth_headers):
    _service(9443, "PatchProd", "1.0")
    _cve("CVE-2099-8001", "PatchProd", "1.0", "1.1")
    res = client.post("/api/v1/patches/identify", json={"target": "127.0.0.1"}, headers=auth_headers)
    assert res.status_code == 200, res.text
    assert res.json()["created"] >= 1

    patches = client.get("/api/v1/patches", headers=auth_headers).json()
    candidate = next(p for p in patches if "CVE-2099-8001" in (p["cve_ids"] or []))
    assert candidate["fixed_version"] == "1.1"
    assert candidate["current_version"] == "1.0"
    assert candidate["status"] == "identified"
    assert candidate["risk_level"] == "high"  # CVSS 8.0
    assert candidate["upgrade_risk"] in {"medium", "high"}

    again = client.post("/api/v1/patches/identify", json={"target": "127.0.0.1"}, headers=auth_headers).json()
    assert again["created"] == 0
    assert again["updated"] >= 1


def test_fixed_version_is_not_a_candidate(client, auth_headers):
    _service(9444, "PatchProd2", "2.0")
    _cve("CVE-2099-8002", "PatchProd2", "2.0", "2.0")
    res = client.post("/api/v1/patches/identify", json={"target": "127.0.0.1"}, headers=auth_headers).json()
    assert res["skipped_already_fixed_version"] >= 1
    patches = client.get("/api/v1/patches", headers=auth_headers).json()
    assert not any("CVE-2099-8002" in (p["cve_ids"] or []) for p in patches)


def test_identify_refuses_out_of_scope(client, auth_headers):
    assert client.post("/api/v1/patches/identify", json={"target": "203.0.113.9"}, headers=auth_headers).status_code == 403


def test_plan_approve_verify_workflow(client, auth_headers):
    _service(9445, "PatchProd3", "3.0")
    _cve("CVE-2099-8003", "PatchProd3", "3.0", "3.1")
    client.post("/api/v1/patches/identify", json={"target": "127.0.0.1"}, headers=auth_headers)
    candidate = next(p for p in client.get("/api/v1/patches", headers=auth_headers).json() if "CVE-2099-8003" in (p["cve_ids"] or []))

    no_window = client.post(f"/api/v1/patches/{candidate['id']}/plan", json={}, headers=auth_headers)
    assert no_window.status_code == 422
    planned = client.post(f"/api/v1/patches/{candidate['id']}/plan", json={"maintenance_window": "2099-01-01 02:00-04:00"}, headers=auth_headers)
    assert planned.status_code == 200, planned.text
    assert planned.json()["status"] == "planned"
    assert planned.json()["approval_required"] is True
    assert planned.json()["rollback"]

    create_user("viewer_patch", "viewer")
    viewer = _auth(client, "viewer_patch", "ViewerPassword123!")
    assert client.post(f"/api/v1/patches/{candidate['id']}/approve", headers=viewer).status_code == 403

    approved = client.post(f"/api/v1/patches/{candidate['id']}/approve", headers=auth_headers)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approval_id"]

    verified = client.post(f"/api/v1/patches/{candidate['id']}/verify", headers=auth_headers)
    assert verified.status_code == 200, verified.text
    body = verified.json()
    if body["service_state"] != "open":
        assert body["verified"] is True
