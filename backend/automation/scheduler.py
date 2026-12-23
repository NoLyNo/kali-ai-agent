"""In-process scheduler for automation jobs (single worker, 8 GB friendly).

The scheduler wakes up periodically, executes due jobs one at a time, and can be
stopped cleanly. A job that is disabled is never executed even if due.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any

from backend.automation.jobs import execute_job
from backend.core.logging import get_logger

log = get_logger("scheduler")

TICK_SECONDS = 5


class AutomationScheduler:
    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last_tick: str | None = None
        self._last_jobs: int = 0

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="automation-scheduler")
            self._thread.start()
        log.info("scheduler_started", extra={"event": "scheduler"})

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=6)
        log.info("scheduler_stopped", extra={"event": "scheduler"})

    def status(self) -> dict[str, Any]:
        return {"running": self.running, "last_tick": self._last_tick, "jobs_executed_last_tick": self._last_jobs, "tick_seconds": TICK_SECONDS}

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_due_once(respect_stop=True)
            except Exception:  # noqa: BLE001 - the loop must survive any job error
                log.exception("scheduler_tick_failed", extra={"event": "scheduler"})
            self._stop.wait(TICK_SECONDS)

    PRIORITY_ORDER = {"LOW": 0, "NORMAL": 1, "HIGH": 2, "CRITICAL": 3}

    @staticmethod
    def _utc(value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    def run_due_once(self, now: datetime | None = None, respect_stop: bool = False) -> list[dict[str, Any]]:
        """Execute every due job once: priorities, dependencies, pause and retries."""
        from backend.database.base import get_session_factory
        from backend.database.models import ScheduledJob

        current = now or datetime.now(timezone.utc)
        executed: list[dict[str, Any]] = []
        db = get_session_factory()()
        try:
            jobs = {job.id: job for job in db.query(ScheduledJob).filter(ScheduledJob.enabled.is_(True)).all()}

            def due(job) -> bool:
                if job.paused:
                    return False
                when = self._utc(job.run_at or job.next_run_at)
                return when is None or when <= current

            def dependency_reason(job) -> str:
                for dependency_id in job.depends_on or []:
                    dependency = jobs.get(dependency_id)
                    if dependency is None:
                        return f"dépendance inconnue {dependency_id}"
                    if dependency.last_status != "ok":
                        return f"dépendance {dependency_id[:8]}… non satisfaite ({dependency.last_status or 'jamais exécutée'})"
                return ""

            queue = sorted([j for j in jobs.values() if due(j)], key=lambda j: -self.PRIORITY_ORDER.get(j.priority or "NORMAL", 1))
            for job in queue:
                if respect_stop and self._stop.is_set():
                    break
                if job.max_runs is not None and (job.runs_count or 0) >= job.max_runs:
                    job.enabled = False
                    db.commit()
                    continue
                blocked = dependency_reason(job)
                if blocked:
                    job.last_status = "blocked"
                    job.last_error = blocked[:2000]
                    db.commit()
                    continue
                outcome = execute_job(db, job, actor="scheduler")
                executed.append(outcome)
                if outcome["status"] != "ok":
                    max_retries = int((job.retry_policy or {}).get("max_retries", 1))
                    if (job.retries or 0) < max_retries:
                        job.retries = (job.retries or 0) + 1
                        job.next_run_at = current + timedelta(minutes=5)
                        job.last_error = f"nouvelle tentative {job.retries}/{max_retries} après échec"[:2000]
                        db.commit()
                    else:
                        job.retries = 0
                        db.commit()
        finally:
            db.close()
        self._last_tick = current.isoformat()
        self._last_jobs = len(executed)
        return executed

    def recover_interrupted_jobs(self) -> dict[str, Any]:
        """Never silently resume a job interrupted by a restart: pause + revalidation."""
        from backend.database.base import get_session_factory
        from backend.database.models import ScheduledJob

        db = get_session_factory()()
        try:
            interrupted = db.query(ScheduledJob).filter(ScheduledJob.last_status == "running").all()
            for job in interrupted:
                job.paused = True
                job.last_status = "interrupted"
                job.last_error = "Interruption détectée au redémarrage : reprise non automatique, revalidation requise avant de relancer."
            db.commit()
            return {"recovered": len(interrupted), "job_ids": [j.id for j in interrupted]}
        finally:
            db.close()


automation_scheduler = AutomationScheduler()
