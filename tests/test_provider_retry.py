"""Bounded retry policy: transient provider errors only, then honest fallback."""

from __future__ import annotations

from backend.database.base import get_session_factory
from backend.knowledge import providers as providers_module


def _patch_provider(monkeypatch, provider) -> None:
    monkeypatch.setattr(providers_module, "get_provider", lambda name=None, db=None: provider)
    monkeypatch.setattr(providers_module.time, "sleep", lambda seconds: None)


def test_transient_error_is_retried_once(monkeypatch):
    calls = {"count": 0}

    class FlakyProvider:
        kind = "flaky"
        model = "flaky-1"

        def complete(self, system: str, prompt: str) -> str:
            calls["count"] += 1
            if calls["count"] == 1:
                raise providers_module.ProviderTransientError("flaky API HTTP 503: high demand")
            return "réponse ok après retry"

    _patch_provider(monkeypatch, FlakyProvider())
    db = get_session_factory()()
    try:
        response = providers_module.ask(db, "bonjour")
        assert calls["count"] == 2
        assert "réponse ok après retry" in response.answer
        assert response.provider == "flaky"
    finally:
        db.close()


def test_non_transient_error_is_not_retried(monkeypatch):
    calls = {"count": 0}

    class BrokenProvider:
        kind = "broken"
        model = "broken-1"

        def complete(self, system: str, prompt: str) -> str:
            calls["count"] += 1
            raise providers_module.ProviderError("broken API HTTP 401: invalid key")

    _patch_provider(monkeypatch, BrokenProvider())
    db = get_session_factory()()
    try:
        response = providers_module.ask(db, "bonjour")
        assert calls["count"] == 1  # no retry on a non-transient error
        assert response.provider == "local_rules"
        assert "401" in response.answer
    finally:
        db.close()


def test_transient_error_exhausts_after_two_attempts(monkeypatch):
    calls = {"count": 0}

    class UnavailableProvider:
        kind = "unavailable_test"
        model = "u-1"

        def complete(self, system: str, prompt: str) -> str:
            calls["count"] += 1
            raise providers_module.ProviderTransientError("unavailable_test API HTTP 503: UNAVAILABLE")

    _patch_provider(monkeypatch, UnavailableProvider())
    db = get_session_factory()()
    try:
        response = providers_module.ask(db, "bonjour")
        assert calls["count"] == 2  # bounded
        assert response.provider == "local_rules"
        assert "2 tentative(s)" in response.answer
        assert "503" in response.answer
    finally:
        db.close()


def test_http_status_classification():
    class Response:
        def __init__(self, status: int) -> None:
            self.status_code = status
            self.text = "detail"

    import pytest

    with pytest.raises(providers_module.ProviderTransientError):
        providers_module._check_response(Response(503), "x")
    with pytest.raises(providers_module.ProviderTransientError):
        providers_module._check_response(Response(429), "x")
    with pytest.raises(providers_module.ProviderError) as exc:
        providers_module._check_response(Response(401), "x")
    assert not isinstance(exc.value, providers_module.ProviderTransientError)
    providers_module._check_response(Response(200), "x")  # no raise
