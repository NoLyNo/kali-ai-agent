"""CVE Intelligence Phase 3: justified multi-factor risk prioritization."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.database.models import CVE, Finding, Service
from backend.network.topology import upsert_host
from backend.vulnerabilities.risk import assess_finding


def _service(db, host_id: str, port: int, state: str, name: str) -> Service:
    existing = db.query(Service).filter(Service.host_id == host_id, Service.port == port, Service.protocol == "tcp").first()
    if existing is not None:
        return existing
    service = Service(host_id=host_id, port=port, protocol="tcp", state=state, name=name)
    db.add(service)
    db.commit()
    db.refresh(service)
    return service


def _seed() -> tuple[str, str, str]:
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        host.criticality = "critical"
        db.commit()
        closed = _service(db, host.id, 9401, "closed", "closed-svc")
        opened = _service(db, host.id, 9402, "open", "open-svc")
        if db.get(CVE, "CVE-2099-4001") is None:
            db.add(CVE(cve_id="CVE-2099-4001", description="high cvss only", cvss_score=9.8, source="offline_import"))
        if db.get(CVE, "CVE-2099-4002") is None:
            db.add(CVE(cve_id="CVE-2099-4002", description="kev epss", cvss_score=6.5, source="offline_import"))
        db.commit()
        a = Finding(host_id=host.id, service_id=closed.id, cve_id="CVE-2099-4001", title="CVSS seul", severity="critical", cvss_score=9.8, epss_score=None, kev=False, status="potential", evidence={"confidence": 0.3})
        b = Finding(host_id=host.id, service_id=opened.id, cve_id="CVE-2099-4002", title="KEV+EPSS+exposé", severity="medium", cvss_score=6.5, epss_score=0.9, kev=True, status="potential", evidence={"confidence": 0.5})
        fp = Finding(host_id=host.id, cve_id="CVE-2099-4001", title="faux positif", severity="high", cvss_score=9.8, status="false_positive", evidence={})
        db.add_all([a, b, fp])
        db.commit()
        db.refresh(a)
        db.refresh(b)
        db.refresh(fp)
        return a.id, b.id, fp.id
    finally:
        db.close()


def test_multi_factor_beats_cvss_alone():
    a_id, b_id, _ = _seed()
    db = get_session_factory()()
    try:
        a = assess_finding(db, db.get(Finding, a_id))
        b = assess_finding(db, db.get(Finding, b_id))
        assert a["score"] is not None and b["score"] is not None
        assert 0 <= a["score"] <= 100 and 0 <= b["score"] <= 100
        # KEV + EPSS + exposed service outranks a higher CVSS alone.
        assert b["score"] > a["score"], (a["score"], b["score"])
        assert any("EPSS absent" in item for item in a["missing_factors"])
        assert a["missing_factors"] and not b["missing_factors"]
        assert round(sum(f["weight"] for f in a["factors"]), 5) == 1.0
        assert all({"name", "value", "weight", "contribution", "explanation"} <= set(f) for f in b["factors"])
        assert "Priorité" in b["explanation"]
        assert any(f["name"] == "KEV" and f["normalized"] == 1.0 for f in b["factors"])
        assert a["band"] is not None
    finally:
        db.close()


def test_false_positive_is_excluded():
    _, _, fp_id = _seed()
    db = get_session_factory()()
    try:
        fp = assess_finding(db, db.get(Finding, fp_id))
        assert fp["excluded"] is True
        assert fp["score"] is None
        assert "false_positive" in fp["excluded_reason"]
    finally:
        db.close()


def test_prioritized_api_is_sorted_and_justified(client, auth_headers):
    _seed()
    res = client.get("/api/v1/vulnerabilities/prioritized?limit=20", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["formula"].startswith("score =")
    assert set(body["weights"]) == {"cvss", "epss", "kev", "exposure", "criticality", "confidence"}
    scores = [f["score"] for f in body["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert body["excluded"] >= 1
    assert any(f["band"].startswith(("P1", "P2")) for f in body["findings"])
    assert all(f["factors"] for f in body["findings"])


def test_host_criticality_patch(client, auth_headers):
    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        host_id = host.id
    finally:
        db.close()
    ok = client.patch(f"/api/v1/hosts/{host_id}/criticality?criticality=high", headers=auth_headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["criticality"] == "high"
    bad = client.patch(f"/api/v1/hosts/{host_id}/criticality?criticality=extreme", headers=auth_headers)
    assert bad.status_code == 422
