"""Discovery job manager: persisted jobs, one run at a time, cooperative cancellation.

The cancellation flag is checked before the discovery starts and after each
bounded step - it is never claimed to interrupt a running tool.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict
from backend.core.logging import get_logger
from backend.database.models import NetworkDiscoveryJob

log = get_logger("discovery_jobs")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class DiscoveryJobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._job_id: str | None = None

    @property
    def stop_requested(self) -> bool:
        return self._stop.is_set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "job_id": self._job_id,
                "stop_requested": self._stop.is_set(),
            }

    def start(
        self,
        db: Session,
        *,
        target: str,
        interface: str,
        methods: list[str],
        exclusions: list[str],
        timeout_ms: int,
        max_concurrency: int,
        actor: str,
        mode: str = "manual",
        scopes: list[str] | None = None,
    ) -> NetworkDiscoveryJob:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise Conflict("A discovery job is already running", {"job_id": self._job_id})
            job = NetworkDiscoveryJob(
                target_cidr=target,
                mode=mode,
                scopes=scopes or [target],
                interface=interface,
                methods=methods,
                exclusions=exclusions,
                timeout_ms=timeout_ms,
                max_concurrency=max_concurrency,
                status="queued",
                requested_by=actor,
                progress={"hosts": 0, "tool_used": None, "attempts": []},
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            self._stop.clear()
            self._job_id = job.id
            self._thread = threading.Thread(target=self._run, args=(job.id, target, actor, list(scopes or [target])), daemon=True, name="discovery-job")
            self._thread.start()
            return job

    def cancel(self, db: Session, job_id: str, actor: str) -> dict[str, Any]:
        job = db.get(NetworkDiscoveryJob, job_id)
        if job is None:
            from backend.core.errors import NotFound

            raise NotFound("Discovery job not found", {"job_id": job_id})
        if job.status in {"completed", "cancelled", "failed"}:
            return {"job_id": job_id, "status": job.status, "stop_requested": False, "note": "Job déjà terminé."}
        with self._lock:
            running = self._job_id == job_id
            if running:
                self._stop.set()
        if not running:
            job.status = "cancelled"
            job.finished_at = _now()
            db.commit()
        return {"job_id": job_id, "status": job.status, "stop_requested": running, "note": "Annulation coopérative : effective avant le démarrage ou à la fin de l'étape bornée en cours."}

    def _run(self, job_id: str, target: str, actor: str, scopes: list[str] | None = None) -> None:
        from backend.database.base import get_session_factory
        from backend.discovery.engine import run_discovery

        db = get_session_factory()()
        try:
            job = db.get(NetworkDiscoveryJob, job_id)
            if job is None:
                return
            if self._stop.is_set():
                job.status = "cancelled"
                job.finished_at = _now()
                db.commit()
                return
            job.status = "running"
            job.started_at = _now()
            db.commit()
            try:
                scope_rows: list[dict[str, Any]] = []
                merged_devices: list[dict[str, Any]] = []
                attempts: list[dict[str, Any]] = []
                tool_used = None
                observations = 0
                excluded_ips = 0
                authorized_ips = 0
                for scope in scopes or [target]:
                    if self._stop.is_set():
                        break
                    try:
                        result = run_discovery(
                            db,
                            target=scope,
                            methods=job.methods,
                            exclusions=job.exclusions,
                            actor=actor,
                            job_id=job.id,
                        )
                        merged_devices.extend(result.get("devices") or [])
                        attempts.extend(result.get("attempts") or [])
                        tool_used = tool_used or result.get("tool_used")
                        observations += result.get("observations") or 0
                        excluded_ips += result.get("excluded_ips") or 0
                        authorized_ips += result.get("authorized_ips") or 0
                        scope_rows.append({"cidr": scope, "status": "ok", "devices": len(result.get("devices") or [])})
                    except Exception as exc:  # noqa: BLE001 - one scope failing must not kill the job
                        scope_rows.append({"cidr": scope, "status": "error", "error": f"{type(exc).__name__}: {exc}"[:200]})
                unique_devices = {d["ip"]: d for d in merged_devices}
                job.progress = {
                    "hosts": len(unique_devices),
                    "devices": list(unique_devices.values()),
                    "scopes": scope_rows,
                    "tool_used": tool_used,
                    "attempts": attempts[-40:],
                    "observations": observations,
                    "excluded_ips": excluded_ips,
                    "authorized_ips": authorized_ips,
                }
                job.status = "cancelled" if self._stop.is_set() else "completed"
            except Exception as exc:  # noqa: BLE001 - recorded on the job
                job.status = "failed"
                job.error = f"{type(exc).__name__}: {exc}"[:500]
            job.finished_at = _now()
            db.commit()
        finally:
            db.close()
            log.info("discovery_job_finished", extra={"event": "discovery", "job_id": job_id})


discovery_job_manager = DiscoveryJobManager()
