"""Controlled autonomous audit loop with a real stop control.

The loop chains authorized actions through the orchestrator (so every step is a
traced Task + AgentRun): discovery on the authorized target, bounded port scans of
known in-scope hosts, CVE correlation (with feedback-based learning) and threat
detection. It NEVER leaves AUTHORIZED_NETWORKS and can be stopped at any time:
the stop flag is checked between every step and during the inter-cycle wait.

"Learning" here is deterministic and honest: the correlator reuses analyst
decisions (confirmed / false positive) stored in the database to adjust the
confidence of new matches. No model training happens.
"""

from __future__ import annotations

import copy
import threading
import time
from datetime import datetime, timezone
from typing import Any

from backend.core.errors import Conflict, PolicyDenied
from backend.core.logging import get_logger
from backend.security.policy import PolicyGuard

log = get_logger("autonomy")

MAX_HOSTS_PER_CYCLE = 8
DEFAULT_PORTS = "22,23,80,443,161,445,3389,8080"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _summarize(agent: str, action: str, data: dict[str, Any]) -> dict[str, Any]:
    """Compact, truthful summary of a step result (full result stays in AgentRun)."""
    if not isinstance(data, dict):
        return {"value": str(data)[:300]}
    keys_by_action = {
        "discover": ("tool_used", "authorized_ips"),
        "scan": ("tool", "services_found"),
        "correlate": ("created", "updated", "potential", "unverified", "learning"),
        "evaluate": ("rules_evaluated", "alerts_created", "open_alerts"),
    }
    keys = keys_by_action.get(action, ())
    out = {k: data.get(k) for k in keys if k in data}
    if action == "discover":
        out["hosts"] = len(data.get("hosts") or [])
    return out or {"status": data.get("status", "ok")}


class AutonomyEngine:
    """Single-instance, thread-based runner. One loop at a time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._state: dict[str, Any] = self._empty_state()

    @staticmethod
    def _empty_state() -> dict[str, Any]:
        return {
            "running": False,
            "stop_requested": False,
            "target": None,
            "interval_seconds": 30,
            "max_cycles": 1,
            "cycles_done": 0,
            "started_at": None,
            "finished_at": None,
            "last_cycle": None,
            "cycles": [],
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            state = copy.deepcopy(self._state)
        state["running"] = bool(self._thread and self._thread.is_alive())
        return state

    def start(
        self,
        target: str,
        interval_seconds: int = 30,
        max_cycles: int = 1,
        actor: str = "system",
    ) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise Conflict("Autonomous loop already running", {"target": self._state.get("target")})
            # Authorization is enforced before any thread starts.
            PolicyGuard().assert_target_authorized(target)
            self._stop.clear()
            self._state = {
                **self._empty_state(),
                "running": True,
                "target": target,
                "interval_seconds": interval_seconds,
                "max_cycles": max_cycles,
                "started_at": _now(),
            }
            self._thread = threading.Thread(
                target=self._run,
                args=(target, interval_seconds, max_cycles, actor),
                daemon=True,
                name="autonomy-loop",
            )
            self._thread.start()
        log.info("autonomy_started", extra={"event": "autonomy", "target": target, "max_cycles": max_cycles, "actor": actor})
        return self.status()

    def stop(self, actor: str = "system") -> dict[str, Any]:
        with self._lock:
            running = bool(self._thread and self._thread.is_alive())
            if running:
                self._stop.set()
                self._state["stop_requested"] = True
        if running:
            log.info("autonomy_stop_requested", extra={"event": "autonomy", "actor": actor})
        return {"running": running, "stop_requested": running, "status": self.status()}

    # ── internal loop ────────────────────────────────────────────────────────

    def _sleep_interruptible(self, seconds: int) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self._stop.wait(0.5):
                return

    def _record_step(self, record: dict[str, Any], db, key: str, agent: str, action: str, payload: dict[str, Any], actor: str) -> dict[str, Any]:
        from backend.agents.orchestrator import orchestrator

        if self._stop.is_set():
            record["steps"][key] = {"status": "skipped", "error": "arrêt demandé"}
            return record["steps"][key]
        try:
            out = orchestrator.dispatch(db, agent, action, payload, actor=actor)
            record["steps"][key] = {
                "status": out["status"],
                "task_id": out["task_id"],
                "trace_id": out["trace_id"],
                "summary": _summarize(agent, action, out["data"]),
                "error": out["error"] or None,
            }
        except Exception as exc:  # noqa: BLE001 - one failing step must not kill the loop
            record["steps"][key] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"[:300]}
        return record["steps"][key]

    def _run(self, target: str, interval_seconds: int, max_cycles: int, actor: str) -> None:
        from backend.database.base import get_session_factory
        from backend.database.models import Host

        cycle = 0
        try:
            while cycle < max_cycles and not self._stop.is_set():
                cycle += 1
                record: dict[str, Any] = {"index": cycle, "started_at": _now(), "status": "running", "steps": {}}
                db = get_session_factory()()
                try:
                    self._record_step(record, db, "discovery", "NetworkDiscoveryAgent", "discover", {"target": target}, actor)
                    guard = PolicyGuard()
                    hosts = [
                        h.ip
                        for h in db.query(Host).order_by(Host.last_seen.desc()).all()
                        if guard.is_authorized(h.ip, db=db)
                    ][:MAX_HOSTS_PER_CYCLE]
                    record["steps"]["scan"] = []
                    for ip in hosts:
                        if self._stop.is_set():
                            break
                        record["steps"]["scan"].append(
                            {
                                "target": ip,
                                **self._record_step(
                                    record,
                                    db,
                                    f"scan:{ip}",
                                    "NetworkScannerAgent",
                                    "scan",
                                    {"target": ip, "ports": DEFAULT_PORTS, "tool": "auto"},
                                    actor,
                                ),
                            }
                        )
                    self._record_step(record, db, "correlate", "VulnerabilityAnalysisAgent", "correlate", {}, actor)
                    self._record_step(record, db, "detection", "ThreatDetectionAgent", "evaluate", {}, actor)
                except PolicyDenied as exc:
                    record["error"] = exc.message
                except Exception as exc:  # noqa: BLE001
                    record["error"] = f"{type(exc).__name__}: {exc}"[:300]
                finally:
                    db.close()
                record["status"] = "stopped" if self._stop.is_set() else "completed"
                record["finished_at"] = _now()
                with self._lock:
                    self._state["cycles"] = (self._state["cycles"] + [record])[-20:]
                    self._state["cycles_done"] = cycle
                    self._state["last_cycle"] = record
                if self._stop.is_set():
                    break
                if cycle < max_cycles:
                    self._sleep_interruptible(interval_seconds)
        finally:
            with self._lock:
                self._state["running"] = False
                self._state["finished_at"] = _now()
            log.info("autonomy_finished", extra={"event": "autonomy", "cycles_done": cycle, "stopped": self._stop.is_set()})


autonomy_engine = AutonomyEngine()
