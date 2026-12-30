"""Kali modules B: dynamic PATH detection merged with the whitelisted registry."""

from __future__ import annotations

import subprocess

from backend.database.base import get_session_factory


def test_scan_path_reports_found_and_missing(monkeypatch):
    from backend.tools import dynamic

    def fake_which(name):
        if name == "nmap":
            return r"C:\tools\nmap.exe"
        if name == "sqlmap":
            return r"C:\tools\sqlmap"
        return None

    monkeypatch.setattr(dynamic.shutil, "which", fake_which)
    monkeypatch.setattr(dynamic, "_version", lambda path: "7.95")
    scanned = dynamic.scan_path()
    by_name = {entry["name"]: entry for entry in scanned}
    assert by_name["nmap"]["found"] is True
    assert by_name["nmap"]["version"] == "7.95"
    assert by_name["sqlmap"]["found"] is True
    assert by_name["masscan"]["found"] is False
    assert len(scanned) == len(dynamic.DETECTION_LIST)


def test_version_parsing_is_tolerant(monkeypatch):
    from backend.tools import dynamic

    class Result:
        def __init__(self, stdout, stderr=""):
            self.stdout = stdout
            self.stderr = stderr

    monkeypatch.setattr(dynamic.subprocess, "run", lambda *args, **kwargs: Result("Nmap version 7.99 ( https://nmap.org )"))
    assert dynamic._version("/usr/bin/nmap") == "7.99"

    monkeypatch.setattr(dynamic.subprocess, "run", lambda *args, **kwargs: Result("aucun numéro"))
    assert dynamic._version("/usr/bin/nmap") is None

    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="slow", timeout=3)

    monkeypatch.setattr(dynamic.subprocess, "run", boom)
    assert dynamic._version("/usr/bin/slow") is None


def test_detect_all_merges_registry_and_path(monkeypatch):
    from backend.tools import dynamic

    monkeypatch.setattr(dynamic.shutil, "which", lambda name: "/usr/bin/sqlmap" if name == "sqlmap" else None)
    monkeypatch.setattr(dynamic, "_version", lambda path: "1.8")
    db = get_session_factory()()
    try:
        result = dynamic.detect_all(db)
    finally:
        db.close()

    assert result["detected_at"]
    by_id = {tool["tool_id"]: tool for tool in result["tools"]}
    assert by_id["local_icmp_latency"]["pilotable"] is True
    assert by_id["sqlmap"]["pilotable"] is False
    assert "non pilotable" in by_id["sqlmap"]["reason"]
    assert by_id["sqlmap"]["available"] is True
    assert result["counts"]["pilotable"] >= 20
    assert result["counts"]["kali_tools_found"] >= 1


def test_detect_api_and_rbac(client, auth_headers):
    res = client.post("/api/v1/tools/detect", headers=auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["tools"]
    assert body["detected_at"]

    cached = client.get("/api/v1/tools/detected", headers=auth_headers).json()
    assert cached["detected_at"] == body["detected_at"]

    from tests.helpers import create_user

    create_user("viewer_detect", "viewer")
    login = client.post("/api/v1/auth/login", json={"username": "viewer_detect", "password": "ViewerPassword123!"})
    viewer = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.post("/api/v1/tools/detect", headers=viewer).status_code == 403
    assert client.get("/api/v1/tools/detected", headers=viewer).status_code == 200
