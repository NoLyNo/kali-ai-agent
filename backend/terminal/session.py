"""PTY terminal session: isolated shell, streamed output, guaranteed cleanup.

Why the stdlib `pty` (POSIX): it is present on every Kali install, needs no extra
dependency, and gives the real interactive shell behaviour. On Windows the module
declares itself unavailable instead of faking a terminal.
"""

from __future__ import annotations

import hashlib
import os
import select
import shutil
import signal
import struct
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.security.audit import record_audit
from backend.terminal.policy import validate_terminal_line

if os.name != "nt":
    import fcntl
    import pty
    import termios

SAFE_ENV_KEYS = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "SHELL", "PWD")


def session_id_for(username: str) -> str:
    return hashlib.sha256(f"{username}:{time.time()}".encode()).hexdigest()[:16]


class TerminalSession:
    def __init__(self, db: Session, user: Any, *, shell: str | None = None, inactivity_timeout: int = 600) -> None:
        self.db = db
        self.user = user
        self.shell = shell or os.environ.get("SHELL") or "/bin/bash"
        self.inactivity_timeout = inactivity_timeout
        self.session_id = session_id_for(user.username)
        self.pid: int | None = None
        self.fd: int | None = None
        self.created_at = datetime.now(timezone.utc)
        self.last_activity = time.monotonic()
        self._closed = False

    @property
    def available(self) -> bool:
        return os.name != "nt" and shutil.which(self.shell) is not None

    def start(self) -> dict[str, Any]:
        if not self.available:
            reason = "PTY indisponible sous Windows (terminal natif réservé à l'hôte Linux)"
            if os.name != "nt":
                reason = f"Shell introuvable : {self.shell}"
            return {"started": False, "reason": reason, "session_id": self.session_id}

        pid, fd = pty.fork()
        if pid == 0:  # child
            env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
            env["TERM"] = env.get("TERM", "xterm-256color")
            env["PS1"] = "kali-ai$ "
            try:
                os.execvpe(self.shell, [self.shell, "--norc", "--noprofile", "-i"] if self.shell.endswith("bash") else [self.shell, "-i"], env)
            finally:
                os._exit(127)
        self.pid = pid
        self.fd = fd
        record_audit(self.db, self.user.username, "terminal.start", self.session_id, details={"shell": self.shell, "pid": pid})
        return {"started": True, "session_id": self.session_id, "pid": pid, "shell": self.shell}

    def submit(self, line: str, approval_id: str | None = None) -> dict[str, Any]:
        """Policy check, then (only if allowed) write to the PTY."""
        self.last_activity = time.monotonic()
        decision = validate_terminal_line(self.db, self.user, line, approval_id=approval_id)
        from backend.ai_assistant.guardrails.input_redaction import redact_secrets

        record_audit(
            self.db,
            self.user.username,
            "terminal.submit",
            self.session_id,
            details={
                "allowed": decision["allowed"],
                "category": decision["category"],
                "reason": decision["reason"][:300],
                "command": redact_secrets(line)["redacted"][:200],
            },
        )
        if decision["allowed"] and self.fd is not None and not self._closed:
            command = decision.get("normalized") or line
            os.write(self.fd, (command + "\n").encode("utf-8", errors="replace"))
        return decision

    def read(self, timeout: float = 0.3) -> str:
        if self.fd is None or self._closed:
            return ""
        try:
            ready, _, _ = select.select([self.fd], [], [], timeout)
            if not ready:
                return ""
            return os.read(self.fd, 8192).decode("utf-8", errors="replace")
        except OSError:
            return ""

    def resize(self, rows: int, cols: int) -> None:
        if self.fd is None or self._closed or os.name == "nt":
            return
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def expired(self) -> bool:
        return (time.monotonic() - self.last_activity) > self.inactivity_timeout

    def close(self) -> dict[str, Any]:
        if self._closed:
            return {"closed": True, "already": True}
        self._closed = True
        killed = False
        if self.pid is not None and os.name != "nt":
            try:
                os.killpg(os.getpgid(self.pid), signal.SIGKILL)
                killed = True
            except (ProcessLookupError, PermissionError):
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
        record_audit(self.db, self.user.username, "terminal.close", self.session_id, details={"killed": killed, "pid": self.pid})
        return {"closed": True, "killed": killed, "pid": self.pid}
