"""Security Intelligence: relational knowledge graph rebuild, search and neighbors."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import CVE, Finding, Recommendation, Service
from backend.network.topology import upsert_host
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _seed() -> str:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        if not db.query(Service).filter(Service.host_id == host.id, Service.port == 446, Service.protocol == "tcp").first():
            db.add(Service(host_id=host.id, port=446, protocol="tcp", state="open", name="graph-svc"))
        if db.get(CVE, "CVE-2099-9001") is None:
            db.add(CVE(cve_id="CVE-2099-9001", description="Graph test", cvss_score=7.0, source="offline_import"))
        db.commit()
        finding = db.query(Finding).filter(Finding.title == "Graph finding").first()
        if finding is None:
            finding = Finding(host_id=host.id, cve_id="CVE-2099-9001", title="Graph finding", severity="high", cvss_score=7.0, status="potential", evidence={})
            db.add(finding)
            db.commit()
            db.refresh(finding)
        if not db.query(Recommendation).filter(Recommendation.finding_id == finding.id).first():
            db.add(Recommendation(finding_id=finding.id, title="Graph recommendation", severity="high", priority="P2", solution="mettre à jour"))
            db.commit()
        return host.id
    finally:
        db.close()


def test_graph_rebuild_search_and_neighbors(client, auth_headers):
    host_id = _seed()
    rebuild = client.post("/api/v1/security-intelligence/graph/rebuild", headers=auth_headers)
    assert rebuild.status_code == 200, rebuild.text
    body = rebuild.json()
    assert body["nodes_total"] >= 5
    assert {"asset", "service", "cve", "finding", "recommendation"} <= set(body["kinds"])
    assert body["edges_total"] >= 3
    assert {"exposes", "matches"} <= set(body["relations"])

    again = client.post("/api/v1/security-intelligence/graph/rebuild", headers=auth_headers).json()
    assert again["nodes_created"] == 0  # idempotent (kind, ref_id dedup)
    assert again["edges_created"] == 0

    nodes = client.get("/api/v1/security-intelligence/graph/nodes?kind=asset", headers=auth_headers).json()["nodes"]
    assert nodes and all(n["kind"] == "asset" for n in nodes)
    asset = next(n for n in nodes if n["ref_id"] == host_id)

    neighbors = client.get(f"/api/v1/security-intelligence/graph/neighbors/{asset['id']}?depth=2", headers=auth_headers).json()
    assert neighbors["start"]["id"] == asset["id"]
    assert len(neighbors["nodes"]) >= 2
    assert {"service", "finding"} & {n["kind"] for n in neighbors["nodes"]}
    assert neighbors["depth"] == 2

    filtered = client.get("/api/v1/security-intelligence/graph/nodes?q=CVE-2099-9001", headers=auth_headers).json()["nodes"]
    assert any(n["kind"] == "cve" for n in filtered)

    missing = client.get("/api/v1/security-intelligence/graph/neighbors/doesnotexist", headers=auth_headers)
    assert missing.status_code == 404


def test_graph_rbac(client):
    create_user("viewer_graph", "viewer")
    headers = _auth(client, "viewer_graph", "ViewerPassword123!")
    assert client.get("/api/v1/security-intelligence/graph/nodes", headers=headers).status_code == 200
    assert client.post("/api/v1/security-intelligence/graph/rebuild", headers=headers).status_code == 403
