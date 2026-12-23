"""Model Router: deterministic, explainable provider selection.

- Security decisions always go to the deterministic policy engine, never an LLM.
- Private/infrastructure data stays local unless the administrator explicitly set
  AI_PRIVACY_POLICY=external_allowed.
- Provider choice uses real configuration and measured latency - no invented
  benchmark or cost.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.contracts.common import PrivacyClass
from backend.ai_assistant.contracts.provider import ModelRouteDecision
from backend.core.config import get_settings
from backend.knowledge.provider_metrics import provider_metrics
from backend.knowledge.providers import available_providers

LOCAL_PROVIDERS = {"local", "ollama"}
ROUTABLE_CAPABILITIES = ("classification", "reasoning", "long_context", "private", "security_decision")


def privacy_policy() -> str:
    return get_settings().ai_privacy_policy


def enforce_privacy(provider_name: str | None) -> tuple[str | None, str | None]:
    """Return (effective provider, refusal note). External providers are refused under local_only."""
    if not provider_name or provider_name in LOCAL_PROVIDERS:
        return provider_name, None
    if privacy_policy() == "local_only":
        return "local", f"Fournisseur externe '{provider_name}' refusé : politique de confidentialité local_only (les données d'infrastructure restent locales)."
    return provider_name, None


class ModelRouter:
    def route(self, capability: str, db: Session | None = None, requires_privacy: bool = False) -> ModelRouteDecision:
        if capability == "security_decision":
            return ModelRouteDecision(
                capability=capability,
                provider_id="local",
                model="deterministic-policy-engine",
                privacy=PrivacyClass.LOCAL_ONLY,
                reason="Décision de sécurité : le moteur déterministe (autorisation A/B/C/D) décide, jamais un LLM.",
                deterministic_policy_required=True,
            )

        if requires_privacy or capability == "private":
            if privacy_policy() == "local_only":
                return ModelRouteDecision(
                    capability=capability,
                    provider_id="local",
                    model="deterministic-rag-rules-v1",
                    privacy=PrivacyClass.LOCAL_ONLY,
                    reason="Politique local_only : aucune donnée d'infrastructure n'est envoyée à un fournisseur externe.",
                )

        providers = available_providers(db)
        metrics = provider_metrics.snapshot()
        external = [p for p in providers if p["name"] not in LOCAL_PROVIDERS and p["configured"]]

        def latency(entry: dict[str, Any]) -> float:
            value = (metrics.get(entry["name"]) or {}).get("avg_latency_ms")
            return float(value) if value is not None else float("inf")

        if external:
            best = sorted(external, key=lambda p: (latency(p), p["name"]))[0]
            measured = (metrics.get(best["name"]) or {}).get("avg_latency_ms")
            return ModelRouteDecision(
                capability=capability,
                provider_id=best["name"],
                model=best["model"],
                privacy=PrivacyClass.EXTERNAL_ALLOWED,
                reason=(
                    f"'{best['name']}' configuré pour la capacité '{capability}'"
                    + (f" (latence mesurée {measured} ms)." if measured is not None else " (latence encore inconnue).")
                    + " Aucun coût n'est affiché : l'interface fournisseur n'expose pas les tokens."
                ),
            )

        local = next((p for p in providers if p["name"] == "local"), None)
        return ModelRouteDecision(
            capability=capability,
            provider_id="local",
            model=(local or {}).get("model", "deterministic-rag-rules-v1"),
            privacy=PrivacyClass.LOCAL_ONLY,
            reason="Aucun fournisseur externe configuré : réponse locale déterministe (fonctionne sans LLM).",
        )


model_router = ModelRouter()


def router_status(db: Session | None = None) -> dict[str, Any]:
    return {
        "privacy_policy": privacy_policy(),
        "routes": [model_router.route(capability, db).model_dump() for capability in ROUTABLE_CAPABILITIES],
        "local_providers": sorted(LOCAL_PROVIDERS),
        "note": "Routage déterministe : les décisions de sécurité ne passent jamais par un LLM, et les données d'infrastructure restent locales sauf autorisation explicite.",
    }
