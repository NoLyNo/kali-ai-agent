"""Mission runner: executes one mission at a time in a daemon thread.

The stop control is cooperative: the engine checks the flag between tasks and
pauses the mission (resumable), never mid-tool.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict
from backend.core.logging import get_logger
from backend.database.models import Mission
from backend.orchestration.task_manager import task_manager

log = get_logger("mission_runner")


class MissionRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._mission_id: str | None = None
        self._started_at: str | None = None
        self._last_result: dict[str, Any] | None = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive()),
                "mission_id": self._mission_id,
                "stop_requested": self._stop.is_set(),
                "started_at": self._started_at,
                "last_result": self._last_result,
            }

    def start(self, db: Session, mission_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise Conflict("A mission is already running", {"mission_id": self._mission_id})
            mission = task_manager.get_mission(db, mission_id)
            if mission.status == "WAITING_APPROVAL":
                raise Conflict("Mission requires human approval before execution", {"mission_id": mission_id})
            if mission.status not in {"READY", "PAUSED"}:
                raise Conflict("Mission is not runnable", {"status": mission.status})
            self._stop.clear()
            self._mission_id = mission_id
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._last_result = None
            self._thread = threading.Thread(target=self._run, args=(mission_id, actor), daemon=True, name="mission-runner")
            self._thread.start()
        return self.status()

    def stop(self, db: Session, mission_id: str, actor: str) -> dict[str, Any]:
        with self._lock:
            running = bool(self._thread and self._thread.is_alive()) and self._mission_id == mission_id
            if running:
                self._stop.set()
        return {
            "mission_id": mission_id,
            "running": running,
            "stop_requested": running,
            "note": "Arrêt coopératif : effectif à la fin de la tâche bornée en cours, la mission passe en PAUSED (reprise possible).",
        }

    def _run(self, mission_id: str, actor: str) -> None:
        from backend.database.base import get_session_factory
        from backend.orchestration.langgraph_engine import LangGraphEngine
        from backend.orchestration.python_engine import PythonEngine

        db = get_session_factory()()
        result: dict[str, Any]
        try:
            mission = db.get(Mission, mission_id)
            engine = LangGraphEngine() if mission is not None and mission.engine == "langgraph" else PythonEngine()
            try:
                result = engine.execute_mission(db, mission_id, actor=actor, stop_event=self._stop)
            except Exception as exc:  # noqa: BLE001 - surfaced on the mission
                result = {"mission_id": mission_id, "status": "error", "error": f"{type(exc).__name__}: {exc}"[:500]}
                mission = db.get(Mission, mission_id)
                if mission is not None and mission.status == "RUNNING":
                    mission.status = "FAILED"
                    mission.summary = {**(mission.summary or {}), "error": result["error"]}
                    db.commit()
        finally:
            db.close()
            with self._lock:
                self._last_result = result
            log.info("mission_finished", extra={"event": "mission", "mission_id": mission_id, "status": result.get("status")})


mission_runner = MissionRunner()
