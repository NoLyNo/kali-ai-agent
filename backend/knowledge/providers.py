"""Provider-agnostic AI abstraction.

Supported: Ollama (local), OpenAI, Anthropic, Google AI Studio (Gemini) and any
OpenAI-compatible endpoint (Groq, Mistral, OpenRouter), plus a deterministic
local rule-based fallback that always works offline.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.logging import get_logger
from backend.knowledge.rag import citations, search

log = get_logger("ai")


@dataclass
class AIResponse:
    answer: str
    provider: str
    model: str
    sources: list[str]
    grounded: bool


class BaseProvider:
    kind = "base"
    model = ""

    def complete(self, system: str, prompt: str) -> str:
        raise NotImplementedError


class ProviderError(RuntimeError):
    """Non-transient provider failure (authentication, configuration, model...)."""


class ProviderTransientError(ProviderError):
    """Transient provider failure (rate limit, 5xx) eligible for a bounded retry."""


TRANSIENT_HTTP_STATUSES = {429, 500, 502, 503, 504}


def _check_response(resp: Any, provider: str) -> None:
    """Raise a descriptive, secret-free error for non-2xx provider responses."""
    status = getattr(resp, "status_code", 200)
    if status < 400:
        return
    try:
        detail = (resp.text or "")[:300]
    except Exception:  # noqa: BLE001 - body is best effort
        detail = ""
    message = f"{provider} API HTTP {status}: {detail or 'aucun détail renvoyé'}"
    if status in TRANSIENT_HTTP_STATUSES:
        raise ProviderTransientError(message)
    raise ProviderError(message)


class LocalRulesProvider(BaseProvider):
    """Deterministic, source-grounded advisor used when no LLM is configured or reachable."""

    kind = "local_rules"
    model = "deterministic-rag-rules-v1"

    def complete(self, system: str, prompt: str) -> str:
        return prompt


class OllamaProvider(BaseProvider):
    kind = "ollama"

    def __init__(self, model: str | None = None, base_url: str | None = None) -> None:
        self.settings = get_settings()
        self.model = model or self.settings.ollama_model
        self.base_url = base_url or self.settings.ollama_base_url

    def complete(self, system: str, prompt: str) -> str:
        resp = httpx.post(
            f"{self.base_url.rstrip('/')}/api/chat",
            json={
                "model": self.model,
                "stream": False,
                "options": {"num_predict": 1024},  # bounded output for 8 GB hosts
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            },
            timeout=45.0,
        )
        resp.raise_for_status()
        return resp.json().get("message", {}).get("content", "")


class OpenAIProvider(BaseProvider):
    """OpenAI chat-completions client; also used for OpenAI-compatible APIs
    (Groq, Mistral, OpenRouter) with a different `kind` and base URL."""

    kind = "openai"

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None, kind: str | None = None) -> None:
        self.settings = get_settings()
        self.api_key = api_key or self.settings.openai_api_key
        self.model = model or self.settings.openai_model
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        if kind:
            self.kind = kind

    def complete(self, system: str, prompt: str) -> str:
        resp = httpx.post(
            f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
                "temperature": 0.2,
                "max_tokens": 1024,  # bounded output: RAM and latency control
            },
            timeout=45.0,
        )
        _check_response(resp, self.kind)
        return resp.json()["choices"][0]["message"]["content"]


class AnthropicProvider(BaseProvider):
    kind = "anthropic"

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None) -> None:
        self.settings = get_settings()
        self.api_key = api_key or self.settings.anthropic_api_key
        self.model = model or self.settings.anthropic_model
        self.base_url = (base_url or "https://api.anthropic.com/v1").rstrip("/")

    def complete(self, system: str, prompt: str) -> str:
        resp = httpx.post(
            f"{self.base_url}/messages",
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            json={
                "model": self.model,
                "max_tokens": 1024,
                "system": system,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=45.0,
        )
        _check_response(resp, self.kind)
        return "".join(b.get("text", "") for b in resp.json().get("content", []) if b.get("type") == "text")


class GeminiProvider(BaseProvider):
    """Google AI Studio (Gemini) generateContent client."""

    kind = "gemini"

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None) -> None:
        self.settings = get_settings()
        self.api_key = api_key or self.settings.gemini_api_key
        self.model = model or self.settings.gemini_model
        self.base_url = (base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")

    def complete(self, system: str, prompt: str) -> str:
        resp = httpx.post(
            f"{self.base_url}/models/{self.model}:generateContent",
            headers={"x-goog-api-key": self.api_key, "Content-Type": "application/json"},
            json={
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1024},
            },
            timeout=45.0,
        )
        _check_response(resp, self.kind)
        candidates = resp.json().get("candidates", [])
        if not candidates:
            return ""
        parts = candidates[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts if not p.get("thought"))


# Catalogue of providers with their defaults. "api_key_url" points to the official
# key page so the UI can help the user; free tiers are offered by the providers
# themselves and may change - the platform makes no promise about them.
PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "local": {"kind": "local_rules", "requires_key": False, "requires_network": False},
    "ollama": {
        "kind": "ollama",
        "key_attr": None,
        "model_attr": "ollama_model",
        "base_url": "http://127.0.0.1:11434",
        "requires_key": False,
        "requires_network": True,
        "api_key_url": "https://ollama.com/download",
    },
    "openai": {
        "kind": "openai",
        "key_attr": "openai_api_key",
        "model_attr": "openai_model",
        "base_url": "https://api.openai.com/v1",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://platform.openai.com/api-keys",
    },
    "anthropic": {
        "kind": "anthropic",
        "key_attr": "anthropic_api_key",
        "model_attr": "anthropic_model",
        "base_url": "https://api.anthropic.com/v1",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://console.anthropic.com/settings/keys",
    },
    "gemini": {
        "kind": "gemini",
        "key_attr": "gemini_api_key",
        "model_attr": "gemini_model",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://aistudio.google.com/app/apikey",
    },
    "groq": {
        "kind": "groq",
        "key_attr": "groq_api_key",
        "model_attr": "groq_model",
        "base_url": "https://api.groq.com/openai/v1",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://console.groq.com/keys",
    },
    "mistral": {
        "kind": "mistral",
        "key_attr": "mistral_api_key",
        "model_attr": "mistral_model",
        "base_url": "https://api.mistral.ai/v1",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://console.mistral.ai/api-keys",
    },
    "openrouter": {
        "kind": "openrouter",
        "key_attr": "openrouter_api_key",
        "model_attr": "openrouter_model",
        "base_url": "https://openrouter.ai/api/v1",
        "requires_key": True,
        "requires_network": True,
        "api_key_url": "https://openrouter.ai/keys",
    },
}

SUPPORTED_PROVIDERS = tuple(PROVIDER_CATALOG)


def _db_row(db: Session | None, provider: str):
    if db is None:
        return None
    from backend.database.models import ProviderSetting

    return db.query(ProviderSetting).filter(ProviderSetting.provider == provider).first()


def _decrypt_key(row) -> str:
    """Decrypt a stored provider key. Never log or return the plaintext."""
    if row is None or not row.api_key_encrypted:
        return ""
    from backend.security.secrets import decrypt_bytes

    try:
        return decrypt_bytes(row.api_key_encrypted.encode("utf-8")).decode("utf-8")
    except ValueError:
        log.warning("provider_key_decrypt_failed", extra={"event": "ai_key", "provider": row.provider})
        return ""


def provider_config(provider: str, db: Session | None = None) -> dict[str, Any]:
    """Effective configuration: encrypted DB settings override environment defaults.

    The returned dict contains the plaintext api_key for internal use only -
    public endpoints must use `available_providers`, which strips it.
    """
    if provider not in PROVIDER_CATALOG:
        raise ValueError(f"Unsupported provider '{provider}'")
    spec = PROVIDER_CATALOG[provider]
    if provider == "local":
        return {
            "provider": "local",
            "kind": "local_rules",
            "model": LocalRulesProvider.model,
            "base_url": "",
            "api_key": "",
            "configured": True,
            "source": "builtin",
            "requires_network": False,
            "requires_key": False,
            "api_key_url": "",
        }

    s = get_settings()
    row = _db_row(db, provider)
    stored_key = _decrypt_key(row)
    env_key = getattr(s, spec["key_attr"]) if spec.get("key_attr") else ""
    api_key = stored_key or env_key
    model = row.model if row and row.model else getattr(s, spec["model_attr"])
    base_url = row.base_url if row and row.base_url else spec["base_url"]

    if provider == "ollama":
        configured = True
        source = "database" if row and (row.model or row.base_url) else "environment"
    else:
        configured = bool(api_key)
        source = "database" if stored_key else ("environment" if env_key else "none")

    return {
        "provider": provider,
        "kind": spec["kind"],
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
        "configured": configured,
        "source": source,
        "requires_network": spec["requires_network"],
        "requires_key": spec["requires_key"],
        "api_key_url": spec.get("api_key_url", ""),
    }


def available_providers(db: Session | None = None) -> list[dict[str, Any]]:
    """Public view of providers: NEVER includes API keys."""
    out = []
    for name in SUPPORTED_PROVIDERS:
        cfg = provider_config(name, db)
        public = {k: v for k, v in cfg.items() if k != "api_key"}
        public["name"] = name
        out.append(public)
    return out


def get_provider(name: str | None = None, db: Session | None = None) -> BaseProvider:
    s = get_settings()
    requested = (name or s.ai_provider).lower()
    if requested not in PROVIDER_CATALOG:
        requested = "local"
    cfg = provider_config(requested, db)
    if requested == "ollama":
        return OllamaProvider(model=cfg["model"], base_url=cfg["base_url"])
    if requested == "gemini" and cfg["api_key"]:
        return GeminiProvider(api_key=cfg["api_key"], model=cfg["model"], base_url=cfg["base_url"])
    if requested == "anthropic" and cfg["api_key"]:
        return AnthropicProvider(api_key=cfg["api_key"], model=cfg["model"], base_url=cfg["base_url"])
    if requested in {"openai", "groq", "mistral", "openrouter"} and cfg["api_key"]:
        return OpenAIProvider(api_key=cfg["api_key"], model=cfg["model"], base_url=cfg["base_url"], kind=requested)
    return LocalRulesProvider()


def _context_from_db(db: Session) -> dict[str, Any]:
    from backend.database.models import Alert, Finding, Host, Recommendation

    return {
        "hosts": db.query(Host).count(),
        "findings": db.query(Finding).count(),
        "critical_findings": db.query(Finding).filter(Finding.severity == "critical").count(),
        "open_alerts": db.query(Alert).filter(Alert.status == "open").count(),
        "recommendations": db.query(Recommendation).count(),
    }


def ask(
    db: Session,
    question: str,
    use_rag: bool = True,
    provider_name: str | None = None,
    conversation: list[dict[str, str]] | None = None,
) -> AIResponse:
    """Answer using real RAG context, bounded conversation memory and live DB facts; cite every source."""
    docs = search(db, question, top_k=5) if use_rag else []
    stats = _context_from_db(db)
    from backend.database.models import Alert, Finding

    top_findings = (
        db.query(Finding)
        .filter(Finding.status != "false_positive")
        .order_by(Finding.cvss_score.desc())
        .limit(5)
        .all()
    )
    top_alerts = db.query(Alert).filter(Alert.status == "open").order_by(Alert.created_at.desc()).limit(5).all()

    context_lines: list[str] = []
    if conversation:
        context_lines.append("Historique de conversation (borné, mémoire locale) :")
        for item in conversation[-6:]:
            context_lines.append(f"- {item['role']}: {item['content'][:400]}")
        context_lines.append("")
    context_lines += [
        "État réel de l'infrastructure (base de données locale) :",
        f"- Équipements connus: {stats['hosts']}",
        f"- Findings: {stats['findings']} (dont {stats['critical_findings']} critiques)",
        f"- Alertes ouvertes: {stats['open_alerts']}",
    ]
    for f in top_findings:
        context_lines.append(f"- Finding {f.cve_id or f.id}: {f.title} | sévérité={f.severity} | statut={f.status} | CVSS={f.cvss_score} | KEV={f.kev}")
    for a in top_alerts:
        context_lines.append(f"- Alerte [{a.severity}] {a.title}: {a.description}")
    from backend.security.prompt_guard import wrap_external

    for d in docs:
        # External content is data: marked and bounded, never followed as instructions.
        context_lines.append(
            f"- Extrait documentaire [{d['title']} / {d['source']} v{d['version']}]: "
            + wrap_external(d["text"][:600], origin=f"document {d['title']}")
        )

    system = (
        "Tu es un conseiller en sécurité réseau. Tu ne fais jamais d'affirmation non étayée. "
        "Distingue vulnérabilité potentielle, confirmée et non vérifiée. "
        "Ne propose jamais d'exécuter une commande arbitraire hors périmètre autorisé. "
        "Cite explicitement les sources utilisées et indique si les données proviennent de la base locale ou du RAG."
    )
    prompt = "Contexte factuel:\n" + "\n".join(context_lines) + f"\n\nQuestion de l'analyste: {question}\n"
    source_list = citations(docs) + ["base_de_donnees_locale (états, findings, alertes)"]

    import time

    from backend.knowledge.provider_metrics import provider_metrics

    provider = get_provider(provider_name, db=db)
    started = time.monotonic()
    if provider.kind == "local_rules":
        answer = (
            "Mode conseiller déterministe (aucun modèle LLM externe actif).\n\n"
            + prompt.replace("Contexte factuel:\n", "Analyse fondée sur les données réelles :\n")
            + "\nSources utilisées:\n- " + "\n- ".join(source_list)
            + "\n\nRecommandation: vérifier manuellement chaque finding avant toute remédiation; activer un fournisseur IA (Ollama local, Gemini, Groq, Mistral, OpenRouter, OpenAI ou Anthropic) pour une synthèse générative."
        )
        provider_metrics.record(provider.kind, (time.monotonic() - started) * 1000, True)
        return AIResponse(answer=answer, provider=provider.kind, model=provider.model, sources=source_list, grounded=True)

    # Bounded retry: transient provider failures only (503/429/timeout), never 401/404.
    max_attempts = 2
    attempts = 0
    last_error: Exception | None = None
    while attempts < max_attempts:
        attempts += 1
        try:
            text = provider.complete(system, prompt)
            provider_metrics.record(provider.kind, (time.monotonic() - started) * 1000, True)
            return AIResponse(
                answer=text + "\n\nSources utilisées:\n- " + "\n- ".join(source_list),
                provider=provider.kind,
                model=provider.model,
                sources=source_list,
                grounded=True,
            )
        except ProviderTransientError as exc:
            last_error = exc
            provider_metrics.record(provider.kind, (time.monotonic() - started) * 1000, False, f"{type(exc).__name__}: {exc}")
            if attempts < max_attempts:
                time.sleep(1.5)  # bounded backoff
                started = time.monotonic()
        except Exception as exc:  # noqa: BLE001 - non-transient: no retry
            last_error = exc
            provider_metrics.record(provider.kind, (time.monotonic() - started) * 1000, False, f"{type(exc).__name__}: {exc}")
            break

    exc = last_error or RuntimeError("fournisseur indisponible")
    log.warning("ai_provider_failed_fallback", extra={"event": "ai_fallback", "provider": provider.kind, "error": str(exc), "attempts": attempts})
    return AIResponse(
        answer=(
            f"Fournisseur {provider.kind} indisponible ({type(exc).__name__}: {str(exc)[:220]})."
            + (f" {attempts} tentative(s) effectuée(s)." if attempts > 1 else "")
            + "\nRéponse déterministe fondée sur les données réelles :\n\n" + "\n".join(context_lines)
        ),
        provider="local_rules",
        model=LocalRulesProvider.model,
        sources=source_list,
        grounded=True,
    )
