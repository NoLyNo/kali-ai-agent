"""Security Intelligence: SBOM import (CycloneDX/SPDX), analysis and RBAC."""

from __future__ import annotations

import json

from backend.database.base import get_session_factory
from backend.database.models import CVE
from tests.helpers import create_user

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {
            "type": "library",
            "name": "openssl",
            "version": "3.0.1",
            "purl": "pkg:generic/openssl@3.0.1",
            "supplier": {"name": "OpenSSL Project"},
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "bom-ref": "openssl",
        },
        {"type": "library", "name": "mystery", "version": "", "supplier": {"name": "Unknown"}},
        {"type": "library", "name": "openssl", "version": "3.0.1"},  # duplicate merged
    ],
    "dependencies": [{"ref": "openssl", "dependsOn": ["libcrypto"]}],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "packages": [
        {
            "SPDXID": "SPDXRef-A",
            "name": "nginx",
            "versionInfo": "1.25.0",
            "supplier": "Organization: NGINX",
            "licenseDeclared": "BSD-2-Clause",
            "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/nginx@1.25.0"}],
        }
    ],
    "relationships": [{"spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-B"}],
}


def _upload(client, auth_headers, payload, filename="bom.json"):
    data = json.dumps(payload).encode("utf-8")
    return client.post("/api/v1/sbom/import", files={"file": (filename, data, "application/json")}, headers=auth_headers)


def test_import_cyclonedx(client, auth_headers):
    res = _upload(client, auth_headers, CYCLONEDX)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["format"] == "cyclonedx"
    assert body["spec_version"] == "1.5"
    assert body["components"] == 2  # duplicate merged
    detail = client.get(f"/api/v1/sbom/{body['id']}", headers=auth_headers).json()
    assert {c["name"] for c in detail["components"]} == {"openssl", "mystery"}
    openssl = next(c for c in detail["components"] if c["name"] == "openssl")
    assert openssl["license"] == "Apache-2.0"
    assert openssl["depends_on"] == 1


def test_import_spdx(client, auth_headers):
    res = _upload(client, auth_headers, SPDX, "sbom.spdx.json")
    assert res.status_code == 200, res.text
    assert res.json()["format"] == "spdx"
    detail = client.get(f"/api/v1/sbom/{res.json()['id']}", headers=auth_headers).json()
    nginx = next(c for c in detail["components"] if c["name"] == "nginx")
    assert nginx["purl"] == "pkg:generic/nginx@1.25.0"
    assert nginx["depends_on"] == 1


def test_import_validation(client, auth_headers):
    bad_json = client.post("/api/v1/sbom/import", files={"file": ("bad.json", b"{not json", "application/json")}, headers=auth_headers)
    assert bad_json.status_code == 422
    assert _upload(client, auth_headers, {"random": True}).status_code == 422
    assert _upload(client, auth_headers, {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}).status_code == 422
    too_big = client.post("/api/v1/sbom/import", files={"file": ("big.json", b"x" * (5 * 1024 * 1024 + 1), "application/json")}, headers=auth_headers)
    assert too_big.status_code == 422


def test_analyze_matches_cve_and_is_idempotent(client, auth_headers):
    db = get_session_factory()()
    try:
        if db.get(CVE, "CVE-2099-7001") is None:
            db.add(
                CVE(
                    cve_id="CVE-2099-7001",
                    description="OpenSSL issue",
                    cvss_score=8.2,
                    affected_cpe=["cpe:2.3:a:openssl:openssl:3.0.1"],
                    affected_versions=["3.0.1"],
                    fixed_versions=["3.0.2"],
                    source="offline_import",
                )
            )
        db.commit()
    finally:
        db.close()

    sbom_id = _upload(client, auth_headers, CYCLONEDX).json()["id"]
    first = client.post(f"/api/v1/sbom/{sbom_id}/analyze", headers=auth_headers)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["vulnerable_findings"] >= 1
    assert body["patch_findings"] >= 1
    assert body["components_without_version"] == 1
    assert "non déterminé" in body["abandoned_dependencies"]

    detail = client.get(f"/api/v1/sbom/{sbom_id}", headers=auth_headers).json()
    vulnerable = [f for f in detail["findings"]["items"] if f["kind"] == "vulnerable"]
    assert any(f["cve_id"] == "CVE-2099-7001" for f in vulnerable)
    assert all(f["details"]["confirmed"] is False for f in vulnerable)

    second = client.post(f"/api/v1/sbom/{sbom_id}/analyze", headers=auth_headers).json()
    detail2 = client.get(f"/api/v1/sbom/{sbom_id}", headers=auth_headers).json()
    assert second["vulnerable_findings"] == body["vulnerable_findings"]
    assert detail2["findings"]["counts"] == detail["findings"]["counts"]  # idempotent, no duplicates


def test_sbom_rbac(client):
    create_user("viewer_sbom", "viewer")
    login = client.post("/api/v1/auth/login", json={"username": "viewer_sbom", "password": "ViewerPassword123!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/v1/sbom", headers=headers).status_code == 200
    denied = client.post("/api/v1/sbom/import", files={"file": ("bom.json", json.dumps(CYCLONEDX).encode(), "application/json")}, headers=headers)
    assert denied.status_code == 403
