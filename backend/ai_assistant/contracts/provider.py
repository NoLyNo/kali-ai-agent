"""Provider contracts: unified view of the 8 existing providers.

Usage values are None when the provider does not expose them - never invented.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from backend.ai_assistant.contracts.common import PrivacyClass


class ProviderCapabilities(BaseModel):
    chat: bool = True
    structured_output: bool = False
    tool_calling: bool = False
    streaming: bool = False


class ProviderUsage(BaseModel):
    """None means UNKNOWN: the current provider responses do not expose usage."""

    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    cost_usd: float | None = Field(default=None, ge=0)


class ProviderContract(BaseModel):
    provider_id: str = Field(min_length=2, max_length=32)
    model: str = Field(default="", max_length=128)
    capabilities: ProviderCapabilities = Field(default_factory=ProviderCapabilities)
    available: bool = False
    configured: bool = False
    latency_ms: float | None = Field(default=None, ge=0)
    privacy: PrivacyClass = PrivacyClass.UNKNOWN
    context_limit: int | None = Field(default=None, ge=1)
    fallback_available: bool = True  # the deterministic local provider always works
    usage: ProviderUsage = Field(default_factory=ProviderUsage)

    @property
    def usage_known(self) -> bool:
        return self.usage.prompt_tokens is not None or self.usage.completion_tokens is not None or self.usage.cost_usd is not None


class ModelRouteDecision(BaseModel):
    """Contract only - the router itself is implemented in Phase AI-5."""

    capability: str = Field(min_length=2, max_length=64)
    provider_id: str = Field(min_length=2, max_length=32)
    model: str = Field(default="", max_length=128)
    privacy: PrivacyClass = PrivacyClass.UNKNOWN
    reason: str = Field(default="", max_length=500)
    deterministic_policy_required: bool = False
