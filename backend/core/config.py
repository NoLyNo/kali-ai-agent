"""Application settings loaded from environment / .env."""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("KALI_DATA_DIR", str(PROJECT_ROOT / "data")))
LOG_DIR = Path(os.environ.get("KALI_LOG_DIR", str(PROJECT_ROOT / "logs")))
REPORT_DIR = Path(os.environ.get("KALI_REPORT_DIR", str(PROJECT_ROOT / "reports")))
BACKUP_DIR = Path(os.environ.get("KALI_BACKUP_DIR", str(PROJECT_ROOT / "backups")))
CONFIG_DIR = PROJECT_ROOT / "configs"

PLACEHOLDER_SECRET_MARKERS = ("change_me", "changeme", "dev-only-change-me", "placeholder", "example-secret")


def jwt_secret_issue(value: str) -> str | None:
    """Return a human-readable problem if the JWT secret is unusable/unsafe, else None.

    Never returns the secret itself.
    """
    value = value or ""
    if len(value) < 32:
        return "JWT_SECRET is shorter than 32 characters"
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDER_SECRET_MARKERS):
        return "JWT_SECRET is still an example/placeholder value"
    return None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "KALI AI Network Security Agent"
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    operation_mode: str = "observation"
    passive_only: bool = True
    authorized_networks: str = "127.0.0.1/32"
    jwt_secret: str = "dev-only-change-me-via-env"
    jwt_expire_minutes: int = 60
    backup_encryption_key: str = ""

    database_url: str = "sqlite:///./data/kali_agent.db"

    tool_timeout_seconds: int = 30
    max_concurrent_tools: int = 1
    tool_cpu_seconds: int = 25
    tool_memory_mb: int = 512
    resource_profile: str = "light"
    min_free_ram_mb: int = 384
    conversation_retention_days: int = 90

    @field_validator("ai_privacy_policy")
    @classmethod
    def check_privacy_policy(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in {"local_only", "external_allowed"}:
            raise ValueError("ai_privacy_policy must be local_only or external_allowed")
        return value

    @field_validator("resource_profile")
    @classmethod
    def check_profile(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in {"light", "standard", "advanced"}:
            raise ValueError("resource_profile must be light, standard or advanced")
        return value

    ai_provider: str = "local"
    # local_only: infrastructure data never leaves the host. external_allowed: explicit opt-in.
    ai_privacy_policy: str = "local_only"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2:3b"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-3-5-haiku-latest"
    gemini_api_key: str = ""
    # Verified working default (gemini-2.5-flash is no longer served to new users).
    gemini_model: str = "gemini-3.5-flash-lite"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    mistral_api_key: str = ""
    mistral_model: str = "mistral-small-latest"
    openrouter_api_key: str = ""
    openrouter_model: str = "meta-llama/llama-3.3-70b-instruct:free"

    nvd_api_key: str = ""
    cisa_kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_url: str = "https://api.first.org/data/v1/epss"

    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = ""

    @field_validator("operation_mode")
    @classmethod
    def check_mode(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in {"observation", "audit", "remediation"}:
            raise ValueError("operation_mode must be observation, audit or remediation")
        return value

    def authorized_cidrs(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.authorized_networks.split(","):
            raw = raw.strip()
            if not raw:
                continue
            net = ipaddress.ip_network(raw, strict=False)
            nets.append(net)
        if not nets:
            raise ValueError("At least one AUTHORIZED_NETWORKS CIDR is required")
        return nets

    def is_authorized(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.authorized_cidrs())

    def ensure_directories(self) -> None:
        for path in (DATA_DIR, LOG_DIR, REPORT_DIR, BACKUP_DIR):
            path.mkdir(parents=True, exist_ok=True)
        # Restrictive permissions on POSIX
        if os.name != "nt":
            for path in (DATA_DIR, BACKUP_DIR):
                os.chmod(path, 0o700)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
