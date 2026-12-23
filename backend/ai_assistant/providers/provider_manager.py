"""Provider Manager facade: catalog, resolution, measured completion and fallback.

It does not implement any transport: it composes the existing providers
(backend/knowledge/providers.py) and records real latency metrics.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.knowledge.provider_metrics import provider_metrics
from backend.knowledge.providers import LocalRulesProvider, available_providers, get_provider


@dataclass
class CompletionOutcome:
    text: str
    provider: str
    model: str
    latency_ms: float
    fallback: bool = False
    error: str | None = None


class ProviderManager:
    def catalog(self, db: Session | None = None) -> list[dict[str, Any]]:
        return available_providers(db)

    def resolve(self, name: str | None, db: Session | None = None):
        return get_provider(name, db)

    def complete(
        self,
        system: str,
        prompt: str,
        provider_name: str | None = None,
        db: Session | None = None,
    ) -> CompletionOutcome:
        provider = self.resolve(provider_name, db)
        started = time.monotonic()
        try:
            text = provider.complete(system, prompt)
            latency = round((time.monotonic() - started) * 1000, 1)
            provider_metrics.record(provider.kind, latency, True)
            return CompletionOutcome(text=text, provider=provider.kind, model=provider.model, latency_ms=latency)
        except Exception as exc:  # noqa: BLE001 - fallback is the documented behaviour
            latency = round((time.monotonic() - started) * 1000, 1)
            error = f"{type(exc).__name__}: {exc}"[:300]
            provider_metrics.record(provider.kind, latency, False, error)
            local = LocalRulesProvider()
            return CompletionOutcome(
                text=local.complete(system, prompt),
                provider=local.kind,
                model=local.model,
                latency_ms=latency,
                fallback=True,
                error=error,
            )

    def metrics(self) -> dict[str, dict[str, Any]]:
        return provider_metrics.snapshot()


provider_manager = ProviderManager()
