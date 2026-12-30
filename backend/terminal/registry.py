"""Active terminal sessions registry (closed on a graceful agent stop)."""

from __future__ import annotations

import threading
from typing import Any

_lock = threading.Lock()
_sessions: dict[str, Any] = {}


def register(session: Any) -> None:
    with _lock:
        _sessions[session.session_id] = session


def unregister(session_id: str) -> None:
    with _lock:
        _sessions.pop(session_id, None)


def active_count() -> int:
    with _lock:
        return len(_sessions)


def close_all_sessions() -> int:
    with _lock:
        sessions = list(_sessions.values())
        _sessions.clear()
    closed = 0
    for session in sessions:
        try:
            session.close()
            closed += 1
        except Exception:  # noqa: BLE001 - cleanup must never raise
            continue
    return closed
