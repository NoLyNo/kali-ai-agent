"""Agent lifecycle: persisted state machine driving the EXISTING orchestrator.

States: STOPPED → STARTING → RUNNING → STOPPING → STOPPED, plus FAILED (with a
precise diagnostic). The state is persisted, so it survives a server reload.
A fresh database starts in RUNNING (the platform behaves as before until an
administrator explicitly stops it).
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict
from backend.core.events import event_bus
from backend.database.models import AgentLifecycleState

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "STOPPED": {"STARTING"},
    "STARTING": {"RUNNING", "FAILED", "STOPPED"},
    "RUNNING": {"STOPPING"},
    "STOPPING": {"STOPPED", "FAILED"},
    "FAILED": {"STARTING", "STOPPED"},
}


class LifecycleState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    FAILED = "FAILED"


class AgentLifecycle:
    def __init__(self) -> None:
        self._lock = threading.Lock()

    def _row(self, db: Session) -> AgentLifecycleState:
        row = db.get(AgentLifecycleState, "global")
        if row is None:
            row = AgentLifecycleState(id="global", state="RUNNING")
            db.add(row)
            db.commit()
            db.refresh(row)
        return row

    def is_running(self, db: Session) -> bool:
        return self._row(db).state == "RUNNING"

    def status(self, db: Session) -> dict[str, Any]:
        row = self._row(db)
        return {
            "state": row.state,
            "running": row.state == "RUNNING",
            "last_started_at": row.last_started_at.isoformat() if row.last_started_at else None,
            "last_error": row.last_error,
            "started_by": row.started_by,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "allowed_next": sorted(ALLOWED_TRANSITIONS.get(row.state, set())),
            "note": "État persisté : il survit au rechargement du serveur. Aucune opération privilégiée ne reprend silencieusement après une interruption.",
        }

    def _transition(self, row: AgentLifecycleState, target: str) -> None:
        if target not in ALLOWED_TRANSITIONS.get(row.state, set()):
            raise Conflict(f"Transition {row.state} → {target} impossible", {"current": row.state, "allowed": sorted(ALLOWED_TRANSITIONS.get(row.state, set()))})
        row.state = target

    def _emit(self, state: str, detail: str) -> None:
        event_bus.emit_sync("agent.lifecycle", {"state": state, "detail": detail})

    # ── ordered start ────────────────────────────────────────────────────
    @staticmethod
    def _step_config() -> dict[str, Any]:
        from backend.core.config import get_settings

        settings = get_settings()
        return {"step": "config", "status": "ok", "detail": f"mode={settings.operation_mode} profil={settings.resource_profile} périmètre={settings.authorized_networks[:80]}"}

    @staticmethod
    def _step_tools(db: Session) -> dict[str, Any]:
        from backend.tools.registry import tool_registry

        detected = tool_registry.detect_all()
        available = sum(1 for tool in detected.values() if tool["available"])
        return {"step": "tool_registry", "status": "ok", "detail": f"{available}/{len(detected)} outils disponibles"}

    @staticmethod
    def _step_memory(db: Session) -> dict[str, Any]:
        from backend.knowledge.memory import memory_overview

        overview = memory_overview(db)
        return {"step": "ai_memory", "status": "ok", "detail": f"{overview['conversation']['conversations']} conversation(s), {overview['knowledge']['documents']} document(s)"}

    @staticmethod
    def _step_orchestrator(db: Session) -> dict[str, Any]:
        from backend.agents.orchestrator import orchestrator  # noqa: F401 - existence check
        from backend.agents.registry import AGENT_MODULES

        return {"step": "orchestrator", "status": "ok", "detail": f"{len(AGENT_MODULES)} agents enregistrés"}

    def start(self, db: Session, actor: str) -> dict[str, Any]:
        with self._lock:
            row = self._row(db)
            if row.state == "RUNNING":
                return {**self.status(db), "steps": [], "note": "Déjà en cours d'exécution."}
            self._transition(row, "STARTING")
            db.commit()
            steps: list[dict[str, Any]] = []
            try:
                steps.append(self._step_config())
                steps.append(self._step_tools(db))
                steps.append(self._step_memory(db))
                steps.append(self._step_orchestrator(db))
            except Exception as exc:  # noqa: BLE001 - precise diagnostic required
                row.state = "FAILED"
                row.last_error = f"Échec au démarrage : {type(exc).__name__}: {exc}"[:500]
                db.commit()
                self._emit("FAILED", row.last_error)
                return {**self.status(db), "steps": steps}
            row.state = "RUNNING"
            row.last_error = ""
            row.last_started_at = datetime.now(timezone.utc)
            row.started_by = actor
            db.commit()
            self._emit("RUNNING", f"agent démarré par {actor}")
            return {**self.status(db), "steps": steps}

    def stop(self, db: Session, actor: str) -> dict[str, Any]:
        with self._lock:
            row = self._row(db)
            if row.state == "STOPPED":
                return {**self.status(db), "closed_terminal_sessions": 0, "note": "Déjà arrêté."}
            self._transition(row, "STOPPING")
            db.commit()
            from backend.terminal.registry import close_all_sessions

            closed = close_all_sessions()  # release terminal PTYs before declaring STOPPED
            row.state = "STOPPED"
            db.commit()
            self._emit("STOPPED", f"agent arrêté par {actor} · {closed} session(s) terminal fermée(s)")
            return {**self.status(db), "closed_terminal_sessions": closed}


agent_lifecycle = AgentLifecycle()
