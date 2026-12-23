"""Resource Manager for 8 GB hosts: real metrics, RAM profiles and concurrency gate.

Three deployment profiles decide how many tools may run at once and how much free
RAM must remain. Every metric comes from psutil on the live machine.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import psutil

from backend.core.config import PROJECT_ROOT, get_settings

PROFILE_LIMITS: dict[str, dict[str, Any]] = {
    "light": {
        "max_concurrent_tools": 1,
        "min_free_ram_mb": 384,
        "description": "FastAPI + React + SQLite + outils légers (défaut 8 Go).",
    },
    "standard": {
        "max_concurrent_tools": 2,
        "min_free_ram_mb": 768,
        "description": "Ajoute PostgreSQL optionnel et Suricata/Zeek (un seul à la fois).",
    },
    "advanced": {
        "max_concurrent_tools": 2,
        "min_free_ram_mb": 1536,
        "description": "Greenbone/Metasploit/Ollama disponibles - jamais tous ensemble.",
    },
}


@dataclass
class GateResult:
    allowed: bool
    reason: str = ""


class ResourceManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._semaphore: threading.BoundedSemaphore | None = None
        self._limit: int | None = None
        self._active = 0

    def _ensure(self) -> int:
        settings = get_settings()
        limit = max(1, min(int(PROFILE_LIMITS[settings.resource_profile]["max_concurrent_tools"]), settings.max_concurrent_tools))
        with self._lock:
            if self._semaphore is None or self._limit != limit:
                self._semaphore = threading.BoundedSemaphore(limit)
                self._limit = limit
            return limit

    def min_free_ram_mb(self) -> int:
        settings = get_settings()
        return max(int(settings.min_free_ram_mb), int(PROFILE_LIMITS[settings.resource_profile]["min_free_ram_mb"]))

    def acquire(self, timeout: float = 5.0) -> GateResult:
        settings = get_settings()
        limit = self._ensure()
        available_mb = psutil.virtual_memory().available // (1024 * 1024)
        required = self.min_free_ram_mb()
        if available_mb < required:
            return GateResult(False, f"RAM insuffisante : {available_mb} Mo libres < {required} Mo requis (profil {settings.resource_profile})")
        assert self._semaphore is not None
        if not self._semaphore.acquire(timeout=timeout):
            return GateResult(False, f"Limite de concurrence atteinte ({limit} outil(s) max, profil {settings.resource_profile})")
        with self._lock:
            self._active += 1
        return GateResult(True)

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1
        if self._semaphore is not None:
            self._semaphore.release()

    def snapshot(self) -> dict[str, Any]:
        settings = get_settings()
        self._ensure()
        vm = psutil.virtual_memory()
        disk = psutil.disk_usage(str(PROJECT_ROOT))
        process = psutil.Process()
        available_mb = vm.available // (1024 * 1024)
        required = self.min_free_ram_mb()
        if available_mb < required:
            status, recommendation = "critical", "Libérez de la mémoire ou arrêtez des services lourds avant de lancer des outils."
        elif available_mb < required * 2:
            status, recommendation = "warn", "Mémoire juste : un seul outil à la fois est recommandé."
        else:
            status, recommendation = "ok", "Ressources suffisantes pour le profil courant."
        return {
            "profile": settings.resource_profile,
            "profiles": PROFILE_LIMITS,
            "ram": {
                "total_mb": vm.total // (1024 * 1024),
                "available_mb": available_mb,
                "used_percent": vm.percent,
                "min_free_required_mb": required,
            },
            "cpu": {"percent": psutil.cpu_percent(interval=None), "cores": psutil.cpu_count()},
            "disk": {"free_gb": round(disk.free / (1024**3), 1), "total_gb": round(disk.total / (1024**3), 1), "used_percent": disk.percent},
            "process": {"rss_mb": round(process.memory_info().rss / (1024 * 1024), 1), "threads": process.num_threads()},
            "concurrency": {"active_tools": self._active, "limit": self._limit},
            "status": status,
            "recommendation": recommendation,
        }


resource_manager = ResourceManager()
