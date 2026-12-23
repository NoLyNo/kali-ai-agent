"""Security Intelligence: attack path hypotheses over the real topology."""

from __future__ import annotations

from backend.core.config import get_settings
from backend.database.base import get_session_factory
from backend.database.models import Service, TopologyEdge
from backend.network.topology import upsert_host


def _seed_linked_hosts():
    """Authorize the loopback /24 temporarily (no real network traffic) and link hosts."""
    from backend.security.policy import policy_guard

    get_settings.cache_clear()
    policy_guard.settings = get_settings()
    db = get_session_factory()()
    try:
        h1, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        h2, _ = upsert_host(db, {"ip": "127.0.0.2", "status": "up", "discovery_source": "test_fixture"})
        h3, _ = upsert_host(db, {"ip": "127.0.0.3", "status": "up", "discovery_source": "test_fixture"})
        for host, port in ((h1, 9441), (h2, 445), (h3, 22)):
            if not db.query(Service).filter(Service.host_id == host.id, Service.port == port, Service.protocol == "tcp").first():
                db.add(Service(host_id=host.id, port=port, protocol="tcp", state="open", name=f"svc{port}"))
        for source, target in ((h1, h2), (h2, h3)):
            if not db.query(TopologyEdge).filter(TopologyEdge.source_host_id == source.id, TopologyEdge.target_host_id == target.id).first():
                db.add(TopologyEdge(source_host_id=source.id, target_host_id=target.id, relation="l3"))
        db.commit()
    finally:
        db.close()


def test_analyze_builds_hypothesis_paths(client, auth_headers):
    import os

    from backend.security.policy import policy_guard

    previous = os.environ.get("AUTHORIZED_NETWORKS", "")
    os.environ["AUTHORIZED_NETWORKS"] = "127.0.0.1/32,127.0.0.0/24"
    try:
        _seed_linked_hosts()
        res = client.post("/api/v1/attack-paths/analyze", json={"target": "127.0.0.0/24"}, headers=auth_headers)
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["hosts_analyzed"] >= 3
        assert body["edges"] >= 2
        assert body["paths_found"] >= 1
        assert any("127.0.0.2" in p["title"] for p in body["persisted"])
        assert all(p["technique"] for p in body["persisted"])
        assert "aucune exploitation" in body["note"].lower() or "hypothétique" in body["note"].lower()

        listed = client.get("/api/v1/attack-paths", headers=auth_headers).json()
        stored = next(p for p in listed if p["id"] == body["persisted"][0]["id"])
        assert stored["hypothesis"] is True
        assert stored["evidence"]["hypothesis"] is True
        assert len(stored["steps"]) >= 2
        assert stored["evidence"]["path_score"] > 0

        count_before = len(listed)
        again = client.post("/api/v1/attack-paths/analyze", json={"target": "127.0.0.0/24"}, headers=auth_headers).json()
        count_after = len(client.get("/api/v1/attack-paths", headers=auth_headers).json())
        assert count_after == count_before  # upsert, no duplicates
        assert again["paths_found"] == body["paths_found"]

        denied = client.post("/api/v1/attack-paths/analyze", json={"target": "203.0.113.9"}, headers=auth_headers)
        assert denied.status_code == 403
    finally:
        if previous:
            os.environ["AUTHORIZED_NETWORKS"] = previous
        else:
            os.environ.pop("AUTHORIZED_NETWORKS", None)
        get_settings.cache_clear()
        policy_guard.settings = get_settings()
