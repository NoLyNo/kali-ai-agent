"""Phase 8: RAG Knowledge Engine - hybrid retrieval, document loading, measured evaluation."""

from __future__ import annotations

# Unique titles so the ranking assertions never depend on other tests' corpus.
DOCS = {
    "RAGTEST Durcissement SSH": "Marqueur unique zqragtest. Pour durcir SSH : désactiver PermitRootLogin, PasswordAuthentication, utiliser des clés ed25519, imposer SSHv2 et un AllowUsers restreint.",
    "RAGTEST Sécurité SNMP": "SNMP v1/v2c transmet la communauté en clair. Migrer vers SNMPv3 avec authPriv et supprimer les communautés public/private.",
    "RAGTEST Segmentation VLAN": "Segmenter le réseau en VLAN par rôle : administration, DMZ web, serveurs de données. Filtrer les flux inter-VLAN au pare-feu.",
}


def _ingest_all(client, auth_headers) -> None:
    for title, content in DOCS.items():
        res = client.post("/api/v1/knowledge/documents", json={"title": title, "source": "test-corpus", "content": content}, headers=auth_headers)
        assert res.status_code == 200, res.text


def test_hybrid_search_ranks_the_right_document(client, auth_headers):
    _ingest_all(client, auth_headers)
    res = client.get("/api/v1/knowledge/search?q=zqragtest%20PermitRootLogin%20SSH%20durcissement&mode=hybrid", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["mode"] == "hybrid"
    assert body["results"]
    top = body["results"][0]
    assert top["title"] == "RAGTEST Durcissement SSH"
    assert {"lexical_score", "bm25_score", "score"} <= set(top)


def test_lexical_and_hybrid_modes_both_work(client, auth_headers):
    _ingest_all(client, auth_headers)
    lexical = client.get("/api/v1/knowledge/search?q=communaut%C3%A9%20SNMP&mode=lexical", headers=auth_headers).json()
    hybrid = client.get("/api/v1/knowledge/search?q=communaut%C3%A9%20SNMP&mode=hybrid", headers=auth_headers).json()
    assert lexical["mode"] == "lexical"
    assert lexical["results"] and hybrid["results"]
    assert hybrid["results"][0]["title"] == "RAGTEST Sécurité SNMP"
    invalid = client.get("/api/v1/knowledge/search?q=test&mode=bogus", headers=auth_headers)
    assert invalid.status_code == 422


def test_document_upload_accepts_text_and_refuses_binary(client, auth_headers):
    md = "# Procédure\n\nRedémarrer le service après sauvegarde de configuration.".encode("utf-8")
    ok = client.post("/api/v1/knowledge/documents/upload", files={"file": ("procedure.md", md)}, headers=auth_headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["doc_type"] == "md"
    assert ok.json()["chunks"] >= 1

    binary = client.post("/api/v1/knowledge/documents/upload", files={"file": ("malware.exe", b"MZ\x90\x00\x03\x00\x00\x00")}, headers=auth_headers)
    assert binary.status_code == 422

    invalid_utf8 = client.post("/api/v1/knowledge/documents/upload", files={"file": ("bad.txt", b"\xff\xfe\x00\x01\x02\x03 text")}, headers=auth_headers)
    assert invalid_utf8.status_code == 422


def test_retrieval_evaluation_is_measured(client, auth_headers):
    _ingest_all(client, auth_headers)
    res = client.post(
        "/api/v1/knowledge/evaluate",
        json={
            "cases": [
                {"query": "PermitRootLogin clés SSH", "expected_title": "RAGTEST Durcissement SSH"},
                {"query": "communauté SNMP authPriv", "expected_title": "RAGTEST Sécurité SNMP"},
                {"query": "VLAN administration DMZ", "expected_title": "RAGTEST Segmentation VLAN"},
            ],
            "top_k": 5,
        },
        headers=auth_headers,
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["hit_rate_pct"] is not None
    assert 0 <= body["hit_rate_pct"] <= 100
    assert body["hit_rate_pct"] >= 66.0  # at least 2 of 3 clear queries must hit
    assert body["mrr"] is not None and body["mrr"] > 0
    assert len(body["cases"]) == 3
    assert all({"query", "expected_title", "rank", "hit"} <= set(case) for case in body["cases"])
