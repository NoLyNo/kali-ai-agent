"""End-to-end validation of Phases 5–12 against real execution and real DB state."""

from __future__ import annotations

import os
import socket
import threading

import pytest

from backend.core.config import BACKUP_DIR, REPORT_DIR, get_settings
from backend.database.base import get_session_factory
from backend.database.models import ConfigBackup, Finding, Host, Service
from backend.security.secrets import read_encrypted
from backend.security.tokens import decode_token
from tests.helpers import create_user


def _auth(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _ensure_loopback_host() -> str:
    """Create/return the 127.0.0.1 host so tests never depend on execution order."""
    from backend.network.topology import upsert_host

    db = get_session_factory()()
    try:
        host, _ = upsert_host(db, {"ip": "127.0.0.1", "status": "up", "discovery_source": "test_fixture"})
        return host.id
    finally:
        db.close()


def test_network_scope_denies_unauthorized_target(client, auth_headers):
    resp = client.post("/api/v1/scans/scan", json={"target": "198.51.100.10", "ports": "80"}, headers=auth_headers)
    assert resp.status_code == 403, resp.text
    assert "authorized" in resp.json()["detail"]["message"].lower()


def test_real_tcp_scan_and_host_inventory(client, auth_headers):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                listener.settimeout(0.2)
                conn, _ = listener.accept()
                conn.sendall(b"KALI-TEST-SERVICE/1.0\r\n")
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        resp = client.post(
            "/api/v1/scans/scan",
            json={"target": "127.0.0.1", "ports": str(port), "tool": "auto"},
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        # nmap when installed, local TCP probe otherwise - both are real
        assert body["tool"] in {"local_tcp_probe", "nmap"}, body
        assert body["services_found"] >= 1, body

        hosts = client.get("/api/v1/hosts", headers=auth_headers).json()
        assert any(h["ip"] == "127.0.0.1" for h in hosts)
        services = client.get("/api/v1/services", headers=auth_headers).json()
        assert any(s["port"] == port and s["state"] == "open" for s in services)
        topology = client.get("/api/v1/topology", headers=auth_headers).json()
        assert any(n["ip"] == "127.0.0.1" for n in topology["nodes"])
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


def test_discovery_reports_real_tool_availability(client, auth_headers):
    resp = client.post("/api/v1/scans/discover", json={"target": "127.0.0.1"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["authorized_ips"] == 1
    assert isinstance(body["attempts"], list) and body["attempts"]
    for host in body["hosts"]:
        assert host["ip"] == "127.0.0.1"
    # Tool availability is always honest: available implies installed, otherwise a reason
    tools = client.get("/api/v1/system/tools", headers=auth_headers).json()["tools"]
    nmap = next(t for t in tools if t["name"] == "nmap")
    if nmap["available"]:
        assert nmap["installed"] is True
    else:
        assert nmap["reason"]


def test_cve_import_and_evidence_based_correlator(client, auth_headers):
    host_id = _ensure_loopback_host()
    db = get_session_factory()()
    try:
        host = db.get(Host, host_id)
        assert host is not None
        svc = (
            db.query(Service)
            .filter(Service.host_id == host.id, Service.product == "DemoProduct", Service.version == "1.2.3")
            .first()
        )
        if svc is None:
            svc = Service(
                host_id=host.id,
                port=9999,
                protocol="tcp",
                state="open",
                name="demo",
                product="DemoProduct",
                version="1.2.3",
                banner="DemoProduct 1.2.3",
                evidence={"basis": "banner_only"},
            )
            db.add(svc)
            db.commit()
            db.refresh(svc)
    finally:
        db.close()

    cve_body = {
        "cves": [
            {
                "cve_id": "CVE-2026-0001",
                "description": "Test vulnerability for correlator validation",
                "cvss_score": 9.8,
                "kev": True,
                "affected_cpe": ["cpe:2.3:a:demo:demoproduct:1.2.3:*:*:*:*:*:*:*"],
                "affected_versions": ["1.2.3"],
                "source": "offline_import",
            }
        ]
    }
    imported = client.post("/api/v1/cves/import", json=cve_body, headers=auth_headers)
    assert imported.status_code == 200, imported.text
    assert imported.json()["imported"] == 1

    correlated = client.post("/api/v1/vulnerabilities/correlate", headers=auth_headers)
    assert correlated.status_code == 200, correlated.text
    assert correlated.json()["created"] >= 1

    findings = client.get("/api/v1/vulnerabilities", headers=auth_headers).json()
    finding = next((f for f in findings if f["cve_id"] == "CVE-2026-0001"), None)
    assert finding is not None
    # Banner/version match only => potential, never confirmed
    assert finding["status"] == "potential", finding
    assert finding["evidence"]["confirmed"] is False

    denied = client.patch(
        f"/api/v1/vulnerabilities/{finding['id']}/status",
        json={"status": "confirmed", "evidence": {}},
        headers=auth_headers,
    )
    assert denied.status_code == 422, denied.text

    approved = client.patch(
        f"/api/v1/vulnerabilities/{finding['id']}/status",
        json={"status": "confirmed", "evidence": {"tool": "nmap_nse", "proof": "exploit check output"}},
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "confirmed"

    recs = client.get("/api/v1/recommendations", headers=auth_headers).json()
    assert recs and any(r["rollback_procedure"] for r in recs)
    rec_id = next(r["id"] for r in recs if r["finding_id"] == finding["id"])
    assert client.post(f"/api/v1/recommendations/{rec_id}/approve", headers=auth_headers).status_code == 200


def test_encrypted_config_backup_diff_and_weak_settings(client, auth_headers):
    seeds = BACKUP_DIR / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    cfg1 = seeds / "test_ios_1.conf"
    cfg2 = seeds / "test_ios_2.conf"
    cfg1.write_text("service password-encryption\nno enable password 12345\nline vty 0 4\n login\n", encoding="utf-8")
    cfg2.write_text(
        "no service password-encryption\nno enable password 12345\nline vty 0 4\n no login\naccess-list 1 permit ip any any\n",
        encoding="utf-8",
    )
    host_id = _ensure_loopback_host()

    first = client.post(
        "/api/v1/backups",
        json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": cfg1.name},
        headers=auth_headers,
    )
    assert first.status_code == 200, first.text
    b1 = first.json()
    assert b1["status"] == "ok" and len(b1["sha256"]) == 64

    second = client.post(
        "/api/v1/backups",
        json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": cfg2.name},
        headers=auth_headers,
    )
    assert second.status_code == 200, second.text
    b2 = second.json()
    assert b2["status"] == "ok"
    assert b2["diff"]["added_lines"] >= 1
    assert b2["diff"]["anomalies"]
    assert b2["weak_settings"] >= 1

    db = get_session_factory()()
    try:
        backup = db.get(ConfigBackup, b2["backup_id"])
        assert backup is not None
        assert not backup.encrypted_path.endswith(".conf")
        assert read_encrypted(BACKUP_DIR / backup.encrypted_path).decode("utf-8") == cfg2.read_text(encoding="utf-8")
    finally:
        db.close()

    diff_resp = client.get(f"/api/v1/backups/{b2['backup_id']}/diff", headers=auth_headers)
    assert diff_resp.status_code == 200
    assert diff_resp.json()["diffs"]
    cfg1.unlink(missing_ok=True)
    cfg2.unlink(missing_ok=True)


def test_observation_mode_blocks_active_scan_and_restore(monkeypatch, client, auth_headers):
    from backend.security.policy import policy_guard

    monkeypatch.setenv("OPERATION_MODE", "observation")
    monkeypatch.setenv("PASSIVE_ONLY", "true")
    get_settings.cache_clear()
    policy_guard.settings = get_settings()
    try:
        scan = client.post("/api/v1/scans/scan", json={"target": "127.0.0.1", "ports": "80"}, headers=auth_headers)
        assert scan.status_code == 403, scan.text
        assert scan.json()["detail"]["code"] == "POLICY_DENIED"
    finally:
        monkeypatch.setenv("OPERATION_MODE", "audit")
        monkeypatch.setenv("PASSIVE_ONLY", "false")
        get_settings.cache_clear()
        policy_guard.settings = get_settings()


def test_cves_sync_contract_and_root_health(client, auth_headers):
    assert client.get("/health").status_code == 200
    res = client.post("/api/v1/cves/sync", json={"feeds": []}, headers=auth_headers)
    assert res.status_code == 200, res.text
    assert res.json() == {}
    bad = client.post("/api/v1/cves/sync", json={"feeds": ["bogus"]}, headers=auth_headers)
    assert bad.status_code == 422, bad.text


def test_local_ping_measures_loopback_really():
    from backend.tools.builtin import local_icmp_latency

    res = local_icmp_latency("127.0.0.1", count=1, timeout_ms=1000)
    assert res["method"] == "ping"
    assert res["reachable"] is True, res
    assert res["packet_loss_pct"] == 0.0
    assert res["latency_ms"] is not None and res["latency_ms"] >= 0


def test_monitoring_and_detection(client, auth_headers):
    resp = client.post("/api/v1/monitoring/poll?target=127.0.0.1", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["targets"] == 1
    assert len(body["samples"]) == 1
    assert body["samples"][0]["method"] == "ping"
    assert "rules_evaluated" in body["detection"]
    assert client.get("/api/v1/monitoring/samples", headers=auth_headers).status_code == 200
    assert client.get("/api/v1/monitoring/alerts", headers=auth_headers).status_code == 200
    assert client.get("/api/v1/monitoring/snapshot", headers=auth_headers).status_code == 200


def test_rag_ai_chat_and_providers(client, auth_headers):
    doc = client.post(
        "/api/v1/knowledge/documents",
        json={
            "title": "Procédure durcissement SSH",
            "source": "policy-interne",
            "content": "Désactiver PermitRootLogin et PasswordAuthentication; privilégier les clés SSH et SSHv2.",
        },
        headers=auth_headers,
    )
    assert doc.status_code == 200, doc.text
    assert doc.json()["chunks"] >= 1

    search = client.get("/api/v1/knowledge/search?q=PermitRootLogin%20SSH", headers=auth_headers)
    assert search.status_code == 200
    assert search.json()["results"]

    chat = client.post("/api/v1/ai/chat", json={"message": "Comment durcir SSH ?"}, headers=auth_headers)
    assert chat.status_code == 200, chat.text
    body = chat.json()
    assert body["grounded"] is True
    assert body["provider"] == "local_rules"
    assert any("policy-interne" in s for s in body["sources"])
    assert "PermitRootLogin" in body["answer"]

    providers = client.get("/api/v1/ai/providers", headers=auth_headers).json()["providers"]
    names = {p["name"] for p in providers}
    assert {"local", "ollama", "openai", "anthropic", "gemini", "groq", "mistral", "openrouter"} <= names
    assert all("api_key" not in p for p in providers)


def test_reports_html_and_pdf(client, auth_headers):
    html = client.post("/api/v1/reports", json={"title": "Rapport test HTML", "format": "html"}, headers=auth_headers)
    assert html.status_code == 200, html.text
    assert html.json()["summary"]["risk_level"] in {"Nul", "Faible", "Moyen", "Élevé", "Critique"}
    dl = client.get(f"/api/v1/reports/{html.json()['id']}/download", headers=auth_headers)
    assert dl.status_code == 200
    text = dl.text
    assert "Rapport test HTML" in text
    for expected in ("Synthèse exécutive", "INDICE DE RISQUE", "Périmètre et méthodologie", "Annexe A", "Traçabilité", "Limites et avertissement"):
        assert expected in text, expected

    pdf = client.post("/api/v1/reports", json={"title": "Rapport test PDF", "format": "pdf"}, headers=auth_headers)
    assert pdf.status_code == 200, pdf.text
    dl_pdf = client.get(f"/api/v1/reports/{pdf.json()['id']}/download", headers=auth_headers)
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF")
    # Multi-page professional document (cover + sections + annexes)
    assert dl_pdf.content.count(b"/Type /Page") >= 4


def test_orchestrator_tasks_and_dashboard(client, auth_headers):
    task = client.post(
        "/api/v1/tasks",
        json={"agent": "KnowledgeAgent", "action": "search", "payload": {"query": "SSH", "top_k": 2}},
        headers=auth_headers,
    )
    assert task.status_code == 200, task.text
    out = task.json()
    assert out["status"] == "ok" and out["trace_id"] and out["run_id"]
    detail = client.get(f"/api/v1/tasks/{out['task_id']}", headers=auth_headers).json()
    assert detail["status"] == "completed"
    assert detail["runs"] and detail["runs"][0]["agent_name"] == "KnowledgeAgent"

    agents = client.get("/api/v1/agents", headers=auth_headers).json()["agents"]
    assert len(agents) == 14
    overview = client.get("/api/v1/dashboard/overview", headers=auth_headers).json()
    assert overview["hosts"] >= 1
    assert {"findings", "open_alerts", "backups_ok", "reports"} <= set(overview)
    assert overview["backups_ok"] >= 2
    assert overview["reports"] >= 2


def test_equipment_onboarding_scan_and_honest_ssh_failure(client, auth_headers):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        options = client.get("/api/v1/equipment/options", headers=auth_headers)
        assert options.status_code == 200, options.text
        assert options.json()["ssh_key_configured"] is False
        assert "auto" in options.json()["vendors"]
        assert "cisco_ios" in options.json()["vendors"]

        res = client.post(
            "/api/v1/equipment/onboard",
            json={
                "target": "127.0.0.1",
                "vendor": "cisco_ios",
                "username": "auditor",
                "port": 22,
                "config_type": "running-config",
                "scan_ports": str(port),
            },
            headers=auth_headers,
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["host"]["ip"] == "127.0.0.1"
        assert body["host"]["status"] == "up"
        assert body["scan"]["status"] == "ok"
        assert body["scan"]["services_found"] >= 1
        # No SSH key is configured in the test environment: the step must fail honestly,
        # and the failed attempt is persisted as a ConfigBackup row with status=failed.
        assert body["backup"]["status"] == "failed"
        assert "SSH" in body["backup"]["error"] or "BACKUP_SSH_KEY" in body["backup"]["error"]
        assert body["backup"]["backup_id"]
        assert body["improvements"]["status"] == "ok"

        hosts = client.get("/api/v1/hosts", headers=auth_headers).json()
        assert any(h["ip"] == "127.0.0.1" and h["discovery_source"] == "manual_onboarding" for h in hosts)

        denied = client.post(
            "/api/v1/equipment/onboard",
            json={"target": "198.51.100.5", "vendor": "auto", "username": "auditor"},
            headers=auth_headers,
        )
        assert denied.status_code == 403, denied.text
    finally:
        listener.close()


def test_ai_provider_keys_encrypted_and_never_returned(client, auth_headers):
    from backend.database.models import ProviderSetting
    from backend.knowledge.providers import get_provider
    from backend.security.secrets import decrypt_bytes

    settings = client.get("/api/v1/ai/settings", headers=auth_headers)
    assert settings.status_code == 200, settings.text
    providers = {p["name"]: p for p in settings.json()["providers"]}
    assert providers["openai"]["configured"] is False
    assert "api_key" not in providers["openai"]

    secret = "sk-test-SECRETVALUE-123456789"
    put = client.put("/api/v1/ai/settings/openai", json={"api_key": secret, "model": "gpt-4o-mini"}, headers=auth_headers)
    assert put.status_code == 200, put.text
    assert secret not in put.text
    providers = {p["name"]: p for p in put.json()["providers"]}
    assert providers["openai"]["configured"] is True
    assert providers["openai"]["source"] == "database"

    db = get_session_factory()()
    try:
        row = db.query(ProviderSetting).filter(ProviderSetting.provider == "openai").first()
        assert row is not None and row.api_key_encrypted
        assert secret not in row.api_key_encrypted
        assert decrypt_bytes(row.api_key_encrypted.encode()).decode() == secret
    finally:
        db.close()

    short = client.put("/api/v1/ai/settings/anthropic", json={"api_key": "short"}, headers=auth_headers)
    assert short.status_code == 422
    bad_url = client.put("/api/v1/ai/settings/ollama", json={"base_url": "file:///etc/passwd"}, headers=auth_headers)
    assert bad_url.status_code == 422

    create_user("viewer_ai", "viewer")
    viewer_headers = _auth(client, "viewer_ai", "ViewerPassword123!")
    denied = client.put("/api/v1/ai/settings/anthropic", json={"api_key": "sk-ant-test-123456789"}, headers=viewer_headers)
    assert denied.status_code == 403

    db = get_session_factory()()
    try:
        assert get_provider("openai", db).kind == "openai"
    finally:
        db.close()

    deleted = client.delete("/api/v1/ai/settings/openai", headers=auth_headers)
    assert deleted.status_code == 200
    providers = {p["name"]: p for p in deleted.json()["providers"]}
    assert providers["openai"]["configured"] is False


def test_free_ai_providers_catalog_and_gemini_request(monkeypatch, client, auth_headers):
    providers = client.get("/api/v1/ai/providers", headers=auth_headers).json()["providers"]
    names = {p["name"] for p in providers}
    assert {"gemini", "groq", "mistral", "openrouter"} <= names
    gemini = next(p for p in providers if p["name"] == "gemini")
    assert gemini["api_key_url"].startswith("https://")
    assert "api_key" not in gemini

    secret = "AIza-test-key-1234567890"
    put = client.put("/api/v1/ai/settings/gemini", json={"api_key": secret}, headers=auth_headers)
    assert put.status_code == 200, put.text
    assert secret not in put.text

    from backend.database.base import get_session_factory
    from backend.knowledge.providers import GeminiProvider, get_provider

    db = get_session_factory()()
    try:
        assert get_provider("gemini", db).kind == "gemini"
    finally:
        db.close()

    # Validate the real HTTP request shape without any network access.
    captured: dict = {}

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": "bonjour"}]}}]}

    def fake_post(url, **kwargs):
        captured.update(url=url, **kwargs)
        return FakeResp()

    from backend.knowledge import providers as providers_module

    monkeypatch.setattr(providers_module.httpx, "post", fake_post)
    out = GeminiProvider(api_key="test-key", model="gemini-2.5-flash", base_url="https://example.invalid/v1beta").complete("sys", "question")
    assert out == "bonjour"
    assert "gemini-2.5-flash" in captured["url"] and captured["url"].endswith(":generateContent")
    assert captured["headers"]["x-goog-api-key"] == "test-key"
    assert captured["json"]["contents"][0]["parts"][0]["text"] == "question"
    assert captured["json"]["systemInstruction"]["parts"][0]["text"] == "sys"

    client.delete("/api/v1/ai/settings/gemini", headers=auth_headers)


def test_provider_http_error_is_descriptive_and_secret_free(monkeypatch):
    from backend.knowledge import providers as providers_module

    class FakeResp:
        status_code = 401
        text = '{"error": {"message": "Invalid API Key"}}'

        def json(self):
            return {}

    monkeypatch.setattr(providers_module.httpx, "post", lambda url, **kwargs: FakeResp())
    provider = providers_module.OpenAIProvider(
        api_key="bad-key-123456789", model="some-model", base_url="https://example.invalid/v1", kind="groq"
    )
    with pytest.raises(RuntimeError) as exc:
        provider.complete("sys", "q")
    message = str(exc.value)
    assert "groq API HTTP 401" in message
    assert "Invalid API Key" in message
    assert "bad-key-123456789" not in message


def test_operations_dashboard_real_aggregates(client, auth_headers):
    res = client.get("/api/v1/dashboard/operations", headers=auth_headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert 0 <= data["health"]["score"] <= 100
    assert data["health"]["level"] in {"Excellent", "Bon", "Moyen", "Dégradé", "Critique"}
    assert data["health"]["formula"]
    assert len(data["trend"]) == 7
    assert all(set(row) >= {"date", "alertes", "findings", "sauvegardes"} for row in data["trend"])
    kpis = data["kpis"]
    assert kpis["hosts_total"] >= 1
    assert kpis["hosts_up"] <= kpis["hosts_total"]
    assert kpis["backups_ok"] <= kpis["backups_total"]
    assert 0 <= kpis["tools_available"] <= kpis["tools_total"]
    assert data["ai_summary"]["text"] and data["ai_summary"]["sources"]
    assert data["ai_summary"]["provider"].startswith("local_rules")
    assert len(data["topology"]["nodes"]) == kpis["hosts_total"]
    assert all(0 <= a["pct"] <= 100 for a in data["attribution"])
    assert set(data["severity"]) == {"critical", "high", "medium", "low", "info"}
    for alert in data["recent_alerts"]:
        assert alert["incident"].startswith("INC-")
        assert alert["status"] == "open"


def _wait_autonomy(client, auth_headers, timeout=90.0):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = client.get("/api/v1/autonomy/status", headers=auth_headers).json()
        if not status["running"]:
            return status
        time.sleep(0.5)
    raise AssertionError("autonomy loop did not finish in time")


def test_autonomy_loop_runs_real_cycle_and_stops(client, auth_headers):
    _ensure_loopback_host()
    denied = client.post("/api/v1/autonomy/start", json={"target": "198.51.100.7"}, headers=auth_headers)
    assert denied.status_code == 403, denied.text

    started = client.post(
        "/api/v1/autonomy/start",
        json={"target": "127.0.0.1", "interval_seconds": 10, "max_cycles": 1},
        headers=auth_headers,
    )
    assert started.status_code == 200, started.text
    conflict = client.post(
        "/api/v1/autonomy/start",
        json={"target": "127.0.0.1", "interval_seconds": 10, "max_cycles": 1},
        headers=auth_headers,
    )
    assert conflict.status_code == 409, conflict.text

    final = _wait_autonomy(client, auth_headers)
    assert final["cycles_done"] == 1
    cycle = final["last_cycle"]
    assert cycle["status"] == "completed"
    for step in ("discovery", "correlate", "detection"):
        assert cycle["steps"][step]["status"] == "ok", cycle["steps"][step]
    assert cycle["steps"]["scan"] and all(entry["status"] == "ok" for entry in cycle["steps"]["scan"])

    tasks = client.get("/api/v1/tasks", headers=auth_headers).json()
    autonomy_tasks = [t for t in tasks if t["requested_by"] == "admin" and t["agent"] in {"NetworkDiscoveryAgent", "VulnerabilityAnalysisAgent", "ThreatDetectionAgent"}]
    assert len(autonomy_tasks) >= 3

    # Stop control: a long loop must stop promptly when requested.
    client.post("/api/v1/autonomy/start", json={"target": "127.0.0.1", "interval_seconds": 10, "max_cycles": 3}, headers=auth_headers)
    stopped = client.post("/api/v1/autonomy/stop", headers=auth_headers)
    assert stopped.status_code == 200 and stopped.json()["stop_requested"] is True
    final2 = _wait_autonomy(client, auth_headers)
    assert final2["stop_requested"] is True
    assert final2["cycles_done"] < 3


def test_correlator_learns_from_analyst_feedback(client, auth_headers):
    from backend.database.models import CVE as CVEModel
    from backend.database.models import Finding as FindingModel
    from backend.database.models import Service as ServiceModel

    host_id = _ensure_loopback_host()
    db = get_session_factory()()
    try:
        prior = ServiceModel(host_id=host_id, port=9101, protocol="tcp", state="open", name="learn", product="LearnProd", version="9.9")
        current = ServiceModel(host_id=host_id, port=9102, protocol="tcp", state="open", name="learn", product="LearnProd", version="9.9")
        db.add_all([prior, current])
        db.commit()
        db.refresh(prior)
        db.refresh(current)
        db.add(FindingModel(host_id=host_id, service_id=prior.id, title="Ancien faux positif", severity="high", status="false_positive", source="manual"))
        if db.get(CVEModel, "CVE-2026-7777") is None:
            db.add(CVEModel(cve_id="CVE-2026-7777", description="Learning test", cvss_score=7.5, affected_cpe=["cpe:2.3:a:vendor:learnprod:9.9"], affected_versions=["9.9"], source="offline_import"))
        db.commit()
        current_id = current.id
    finally:
        db.close()

    res = client.post("/api/v1/vulnerabilities/correlate", headers=auth_headers)
    assert res.status_code == 200, res.text
    assert res.json()["learning"]["adjusted_to_unverified"] >= 1

    db = get_session_factory()()
    try:
        finding = db.query(FindingModel).filter(FindingModel.service_id == current_id, FindingModel.cve_id == "CVE-2026-7777").first()
        assert finding is not None
        assert finding.status == "unverified"
        assert finding.evidence["learning"]["signal"] == "historique_faux_positifs"
        assert finding.evidence["confidence"] < 0.6
    finally:
        db.close()


def test_config_audit_reports_missing_hardening(client, auth_headers):
    seeds = BACKUP_DIR / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    cfg = seeds / "test_hardening.conf"
    cfg.write_text("hostname test-switch\ninterface GigabitEthernet0/1\n switchport mode access\n", encoding="utf-8")
    host_id = _ensure_loopback_host()
    try:
        res = client.post(
            "/api/v1/backups",
            json={"host_id": host_id, "vendor": "cisco_ios", "protocol": "local", "filename": cfg.name},
            headers=auth_headers,
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["status"] == "ok"
        assert body["weak_settings"] >= 4

        db = get_session_factory()()
        try:
            details = [f.evidence.get("proof", "") for f in db.query(Finding).filter(Finding.host_id == host_id, Finding.source == "config_audit").all()]
            assert any("AAA non activé" in d for d in details)
            assert any("syslog" in d for d in details)
        finally:
            db.close()
    finally:
        cfg.unlink(missing_ok=True)


def test_rbac_viewer_cannot_trigger_scan_or_backup(client):
    create_user("viewer_e2e", "viewer")
    headers = _auth(client, "viewer_e2e", "ViewerPassword123!")
    assert client.get("/api/v1/hosts", headers=headers).status_code == 200
    assert client.post("/api/v1/scans/scan", json={"target": "127.0.0.1", "ports": "80"}, headers=headers).status_code == 403
    assert client.post("/api/v1/monitoring/poll", headers=headers).status_code == 403
    assert client.get("/api/v1/tasks", headers=headers).status_code == 200


def test_websocket_event_stream(client, admin_token):
    with client.websocket_connect(f"/ws/events?token={admin_token}") as ws:
        from backend.core.events import event_bus

        event_bus.emit_sync("test.ping", {"value": 42})
        message = ws.receive_json()
        assert message["type"] == "test.ping"
        assert message["payload"] == {"value": 42}
