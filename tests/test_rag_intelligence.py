"""AI-7: RAG document versioning, freshness, deterministic reranking and mode evaluation."""

from __future__ import annotations

from backend.database.base import get_session_factory

DOCS = [
    ("RAGTEST Versionnement SSH", "Pour durcir SSH : désactiver PermitRootLogin et imposer des clés ed25519. Marqueur unique zqv7."),
    ("RAGTEST Pare-feu", "Règles de pare-feu : deny par défaut puis autoriser les flux nécessaires. Marqueur unique zqv7."),
    ("RAGTEST Sauvegarde", "Sauvegarder les configurations chiffrées avec un hash SHA-256. Marqueur unique zqv7."),
]


def _ingest(client, auth_headers) -> list[str]:
    ids = []
    for title, content in DOCS:
        res = client.post("/api/v1/knowledge/documents", json={"title": title, "source": "test-ai7", "content": content}, headers=auth_headers)
        assert res.status_code == 200, res.text
        ids.append(res.json()["document_id"])
    return ids


def test_document_versioning_supersedes_old(client, auth_headers):
    created = client.post(
        "/api/v1/knowledge/documents",
        json={"title": "RAGTEST Versionné", "source": "test-ai7-version", "content": "version un : contenu alpha zqv9 uniquement"},
        headers=auth_headers,
    ).json()

    new = client.post(
        f"/api/v1/knowledge/documents/{created['document_id']}/version",
        json={"content": "version deux : contenu beta zqv9 uniquement"},
        headers=auth_headers,
    )
    assert new.status_code == 200, new.text
    assert new.json()["version"] == "2"
    assert new.json()["previous_document_id"] == created["document_id"]

    results = client.get("/api/v1/knowledge/search?q=zqv9&mode=lexical", headers=auth_headers).json()["results"]
    texts = " ".join(r["text"] for r in results)
    assert "beta" in texts
    assert "alpha" not in texts  # superseded version excluded from search

    again = client.post(f"/api/v1/knowledge/documents/{created['document_id']}/version", json={"content": "troisième version"}, headers=auth_headers)
    assert again.status_code == 409  # already superseded


def test_document_freshness_is_dated(client, auth_headers):
    from datetime import datetime, timedelta, timezone

    from backend.database.models import KnowledgeDocument

    created = client.post(
        "/api/v1/knowledge/documents",
        json={"title": "RAGTEST Fraîcheur", "source": "test-ai7-fresh", "content": "contenu daté pour la fraîcheur zqv8"},
        headers=auth_headers,
    ).json()

    fresh = client.get(f"/api/v1/knowledge/documents/{created['document_id']}/freshness", headers=auth_headers).json()
    assert fresh["freshness"] == "CURRENT"
    assert fresh["checksum"] and len(fresh["checksum"]) == 64
    assert fresh["age_days"] == 0

    db = get_session_factory()()
    try:
        document = db.get(KnowledgeDocument, created["document_id"])
        document.fetched_at = datetime.now(timezone.utc) - timedelta(days=120)
        db.commit()
    finally:
        db.close()

    stale = client.get(f"/api/v1/knowledge/documents/{created['document_id']}/freshness", headers=auth_headers).json()
    assert stale["freshness"] == "STALE"
    assert stale["age_days"] >= 120


def test_reranker_prefers_exact_phrase_and_explains():
    from backend.ai_assistant.rag.reranker import rerank

    results = [
        {"chunk_id": "a", "title": "Général", "text": "explications diverses sur les réseaux et les serveurs", "score": 0.6, "document_id": "d1", "source": "s", "version": "1", "position": 0},
        {"chunk_id": "b", "title": "SSH", "text": "durcir SSH : désactiver PermitRootLogin et PasswordAuthentication", "score": 0.55, "document_id": "d2", "source": "s", "version": "1", "position": 0},
    ]
    ranked = rerank(results, "durcir SSH PermitRootLogin")
    assert ranked[0]["chunk_id"] == "b"
    # "durcir SSH" is a consecutive run even though the full phrase is not verbatim.
    assert ranked[0]["rerank_basis"]["longest_run"] >= 2
    assert ranked[0]["rerank_basis"]["proximity"] > 0
    assert ranked[0]["rerank_basis"]["base_score"] == 0.55  # base score preserved
    assert all("rerank_score" in row for row in ranked)

    verbatim = rerank(results, "durcir SSH")
    assert verbatim[0]["rerank_basis"]["exact_phrase"] is True


def test_evaluation_compares_three_modes(client, auth_headers):
    _ingest(client, auth_headers)
    res = client.post(
        "/api/v1/knowledge/evaluate",
        json={
            "cases": [
                {"query": "durcir SSH PermitRootLogin clés", "expected_title": "RAGTEST Versionnement SSH"},
                {"query": "pare-feu deny par défaut", "expected_title": "RAGTEST Pare-feu"},
                {"query": "sauvegarde configuration hash", "expected_title": "RAGTEST Sauvegarde"},
            ],
            "top_k": 5,
            "compare_modes": True,
        },
        headers=auth_headers,
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body["by_mode"]) == {"lexical", "hybrid", "hybrid_rerank"}
    for mode in body["by_mode"].values():
        assert mode["hit_rate_pct"] is not None
        assert 0 <= mode["hit_rate_pct"] <= 100
        assert mode["mrr"] is not None
    assert "modes_note" in body
