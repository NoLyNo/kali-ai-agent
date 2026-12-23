"""Shared pytest fixtures. Uses an isolated SQLite database and real app lifespan."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="kali_agent_test_"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["JWT_SECRET"] = "test-only-secret-not-for-production-0123456789"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "TestAdminPassword123!"
os.environ["OPERATION_MODE"] = "audit"
os.environ["PASSIVE_ONLY"] = "false"
os.environ["AUTHORIZED_NETWORKS"] = "127.0.0.1/32"
os.environ["LOG_LEVEL"] = "WARNING"
os.environ["KALI_DATA_DIR"] = str(_TMP / "data")
os.environ["KALI_LOG_DIR"] = str(_TMP / "logs")
os.environ["KALI_REPORT_DIR"] = str(_TMP / "reports")
os.environ["KALI_BACKUP_DIR"] = str(_TMP / "backups")

import pytest
from fastapi.testclient import TestClient

from backend.api.app import app
from backend.core.config import get_settings
from backend.database.base import get_session_factory, init_db
from backend.database.models import User
from backend.security.passwords import hash_password
from backend.tools.registry import tool_registry

get_settings.cache_clear()
init_db()
tool_registry.detect_all()


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def admin_token(client: TestClient) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": "admin", "password": "TestAdminPassword123!"})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture(scope="session")
def auth_headers(admin_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def db():
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def create_user(username: str, role: str = "viewer", password: str = "ViewerPassword123!") -> User:
    from tests.helpers import create_user as _create_user

    return _create_user(username, role, password)
