"""CVE Intelligence Engine Phase 1: advanced search, CVE detail, source freshness."""

from __future__ import annotations

from backend.database.base import get_session_factory

RECORDS = [
    {
        "cve_id": "CVE-2099-1001",
        "description": "Cisco IOS XE remote code execution via web UI",
        "cvss_score": 9.8,
        "kev": True,
        "affected_cpe": ["cpe:2.3:o:cisco:ios_xe:17.3.1"],
        "affected_versions": ["17.3.1"],
        "source": "offline_import",
        "published": "2099-01-10T00:00:00Z",
    },
    {
        "cve_id": "CVE-2099-1002",
        "description": "OpenSSH memory corruption in sshd",
        "cvss_score": 7.5,
        "kev": False,
        "affected_cpe": ["cpe:2.3:a:openbsd:openssh:9.3"],
        "affected_versions": ["9.3"],
        "source": "offline_import",
        "published": "2099-02-10T00:00:00Z",
    },
    {
        "cve_id": "CVE-2099-1003",
        "description": "Minor information leak in example product",
        "cvss_score": 3.1,
        "kev": False,
        "affected_cpe": [],
        "source": "vendor_bulletin",
        "published": "2098-12-01T00:00:00Z",
    },
]


def _import_cves(client, auth_headers, records):
    res = client.post("/api/v1/cves/import", json={"cves": records}, headers=auth_headers)
    assert res.status_code == 200, res.text
    return res.json()


def test_cve_search_filters(client, auth_headers):
    _import_cves(client, auth_headers, RECORDS)

    all_hits = client.get("/api/v1/cves/search", headers=auth_headers).json()
    assert all_hits["total"] >= 3
    assert all_hits["limit"] == 50
    assert all("data_age_days" in item for item in all_hits["results"])
    assert all(item["source"] for item in all_hits["results"])

    by_q = client.get("/api/v1/cves/search?q=openssh", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1002" for r in by_q["results"])
    assert all("openssh" in (r["description"] + r["cve_id"]).lower() for r in by_q["results"])

    by_product = client.get("/api/v1/cves/search?product=cisco", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1001" for r in by_product["results"])

    by_cpe = client.get("/api/v1/cves/search?cpe=cpe:2.3:o:cisco", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1001" for r in by_cpe["results"])

    critical = client.get("/api/v1/cves/search?severity=critical", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1001" for r in critical["results"])
    assert all((r["cvss_score"] or 0) >= 9 for r in critical["results"])

    kev = client.get("/api/v1/cves/search?kev=true", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1001" for r in kev["results"])
    assert all(r["kev"] is True for r in kev["results"])

    recent = client.get("/api/v1/cves/search?published_after=2099-01-01", headers=auth_headers).json()
    assert any(r["cve_id"] == "CVE-2099-1002" for r in recent["results"])
    assert all(r["cve_id"] != "CVE-2099-1003" for r in recent["results"])

    page = client.get("/api/v1/cves/search?limit=2&offset=0", headers=auth_headers).json()
    assert len(page["results"]) <= 2
    assert page["limit"] == 2 and page["offset"] == 0
    assert page["total"] >= 3


def test_cve_search_validation(client, auth_headers):
    assert client.get("/api/v1/cves/search?severity=bogus", headers=auth_headers).status_code == 422
    capped = client.get("/api/v1/cves/search?limit=999", headers=auth_headers).json()
    assert capped["limit"] == 200


def test_cve_detail(client, auth_headers):
    _import_cves(client, auth_headers, [RECORDS[0]])
    detail = client.get("/api/v1/cves/CVE-2099-1001", headers=auth_headers)
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["cve_id"] == "CVE-2099-1001"
    assert body["kev"] is True
    assert body["affected_cpe"] and body["affected_versions"]
    assert body["source"] == "offline_import"
    assert "mitigation" in body
    assert client.get("/api/v1/cves/CVE-0000-0000", headers=auth_headers).status_code == 404


def test_cve_org_connector_normalizes_and_records_source(monkeypatch, client, auth_headers):
    from backend.vulnerabilities.sources import cve_org

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "cveMetadata": {"cveId": "CVE-2099-6001"},
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "Official CVE.org record"}],
                        "metrics": [{"cvssV3_1": {"baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N"}}],
                        "references": [{"url": "https://example.test/advisory"}],
                    }
                },
            }

    monkeypatch.setattr(cve_org.httpx, "get", lambda url, **kwargs: FakeResp())
    res = client.post("/api/v1/cves/sync", json={"feeds": ["cve_org"], "cve_ids": ["CVE-2099-6001"]}, headers=auth_headers)
    assert res.status_code == 200, res.text
    assert res.json()["cve_org"]["updated"] == 1

    detail = client.get("/api/v1/cves/CVE-2099-6001", headers=auth_headers).json()
    assert detail["cvss_score"] == 8.1
    assert "Official CVE.org record" in detail["description"]
    assert detail["source"] == "cve_org"

    status = client.get("/api/v1/cves/sources/status", headers=auth_headers).json()
    entry = next(s for s in status["sources"] if s["name"] == "cve_org")
    assert entry["last_status"] == "ok"
    assert entry["stale"] is False


def test_osv_connector_imports_cve_aliases(monkeypatch, client, auth_headers):
    from backend.vulnerabilities.sources import osv

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"vulns": [{"id": "GHSA-xxxx", "aliases": ["CVE-2099-6002"], "summary": "OpenSSL issue", "affected": [{"versions": ["3.0.1"]}], "references": [{"url": "https://osv.dev/v/1"}]}]}

    monkeypatch.setattr(osv.httpx, "post", lambda url, **kwargs: FakeResp())
    res = client.post(
        "/api/v1/cves/sync",
        json={"feeds": ["osv"], "package": {"name": "openssl", "ecosystem": "Debian", "version": "3.0.1"}},
        headers=auth_headers,
    )
    assert res.status_code == 200, res.text
    assert res.json()["osv"]["updated"] == 1
    assert client.get("/api/v1/cves/CVE-2099-6002", headers=auth_headers).status_code == 200


def test_source_error_is_recorded(monkeypatch, client, auth_headers):
    import httpx

    from backend.vulnerabilities.sources import cve_org

    def boom(url, **kwargs):
        raise httpx.ConnectError("réseau indisponible (test)")

    monkeypatch.setattr(cve_org.httpx, "get", boom)
    res = client.post("/api/v1/cves/sync", json={"feeds": ["cve_org"], "cve_ids": ["CVE-2099-6003"]}, headers=auth_headers)
    assert res.status_code == 200
    assert res.json()["cve_org"]["errors"] >= 1
    status = client.get("/api/v1/cves/sources/status", headers=auth_headers).json()
    entry = next(s for s in status["sources"] if s["name"] == "cve_org")
    assert entry["last_status"] == "error"
    assert "test" in entry["last_error"] or "réseau" in entry["last_error"]


def test_vendor_bulletin_import(client, auth_headers):
    res = client.post(
        "/api/v1/cves/sync",
        json={"feeds": ["vendor_bulletin"], "bulletins": [{"cve_id": "CVE-2099-6004", "description": "Bulletin constructeur", "cvss_score": 6.1, "source": "vendor_bulletin"}]},
        headers=auth_headers,
    )
    assert res.status_code == 200, res.text
    assert res.json()["vendor_bulletin"]["imported"] == 1
    detail = client.get("/api/v1/cves/CVE-2099-6004", headers=auth_headers).json()
    assert detail["source"] == "vendor_bulletin"


def test_source_status_flags_stale_data(client, auth_headers):
    from datetime import datetime, timedelta, timezone

    from backend.database.models import CVESource

    db = get_session_factory()()
    try:
        db.query(CVESource).delete()
        db.add(CVESource(name="nvd", last_sync_at=datetime.now(timezone.utc) - timedelta(days=30), last_status="ok", items_synced=10))
        db.add(CVESource(name="kev", last_sync_at=datetime.now(timezone.utc), last_status="ok", items_synced=5))
        db.commit()
    finally:
        db.close()

    status = client.get("/api/v1/cves/sources/status", headers=auth_headers).json()
    sources = {s["name"]: s for s in status["sources"]}
    assert sources["nvd"]["stale"] is True
    assert sources["kev"]["stale"] is False
    assert sources["osv"]["last_status"] == "never"
    assert sources["osv"]["stale"] is True
    assert "note" in status
