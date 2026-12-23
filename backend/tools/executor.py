"""Controlled execution engine: whitelist, strict validation, isolation, limits, audit."""

from __future__ import annotations

import os
import subprocess
import time

if os.name != "nt":
    import resource
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.errors import PolicyDenied, ToolExecutionError, ToolUnavailable, ValidationError
from backend.core.logging import get_logger
from backend.database.base import get_session_factory
from backend.database.models import ToolInvocation
from backend.security.policy import PolicyGuard
from backend.tools.base import ToolResult, ToolSpec

log = get_logger("executor")


class ControlledExecutor:
    """Never executes a string command. Only pre-registered ToolSpec objects."""

    def __init__(self, policy: PolicyGuard | None = None) -> None:
        self.policy = policy or PolicyGuard()

    def _record(self, spec: ToolSpec, args_display: str, allowed: bool, status: str,
                duration_ms: float | None, return_code: int | None, reason: str, actor: str) -> None:
        db: Session = get_session_factory()()
        try:
            db.add(
                ToolInvocation(
                    tool=spec.name,
                    args_display=args_display[:512],
                    allowed=allowed,
                    status=status,
                    duration_ms=duration_ms,
                    return_code=return_code,
                    reason=reason[:2000],
                    actor=actor,
                )
            )
            db.commit()
        finally:
            db.close()

    def execute(self, spec: ToolSpec, kwargs: dict[str, Any], actor: str = "system", db: Session | None = None) -> ToolResult:
        started = time.monotonic()
        display = f"{spec.name}({', '.join(f'{k}={v}' for k, v in kwargs.items())})"[:512]
        try:
            self.policy.assert_tool_allowed(spec.category, spec.name)
            argv, targets = spec.build_argv(kwargs)
            for target in targets:
                self.policy.assert_target_authorized(target, db=db)

            available, version, reason = spec.detect_version()
            if not available:
                result = ToolResult(tool=spec.name, status="unavailable", error=reason, command_display=display)
                self._record(spec, display, True, "unavailable", None, None, reason, actor)
                return result
            perm_ok, perm_reason = spec.check_permissions()
            if not perm_ok:
                result = ToolResult(tool=spec.name, status="unavailable", error=perm_reason, command_display=display)
                self._record(spec, display, True, "unavailable", None, None, perm_reason, actor)
                return result

            # Administrative kill switch (audited) then the 8 GB resource gate.
            from backend.resources.manager import resource_manager
            from backend.tools.manager import tool_manager

            if not tool_manager.is_enabled(spec.name, db):
                result = ToolResult(tool=spec.name, status="disabled", error="Outil désactivé par l'administrateur", command_display=display)
                self._record(spec, display, True, "disabled", None, None, result.error, actor)
                return result
            gate = resource_manager.acquire()
            if not gate.allowed:
                result = ToolResult(tool=spec.name, status="throttled", error=gate.reason, command_display=display)
                self._record(spec, display, True, "throttled", None, None, gate.reason, actor)
                return result
            try:
                if spec.builtin is not None:
                    return self._run_builtin(spec, kwargs, display, actor, started)
                return self._run_subprocess(spec, argv, display, actor, started)
            finally:
                resource_manager.release()
        except (PolicyDenied, ValidationError, ToolUnavailable) as exc:
            result = ToolResult(tool=spec.name, status="denied" if isinstance(exc, PolicyDenied) else "error", error=exc.message, command_display=display)
            self._record(spec, display, not isinstance(exc, PolicyDenied), result.status, (time.monotonic() - started) * 1000, None, exc.message, actor)
            return result
        except Exception as exc:  # pragma: no cover - defensive
            log.exception("tool_execution_unexpected_error", extra={"tool": spec.name})
            result = ToolResult(tool=spec.name, status="error", error=str(exc), command_display=display)
            self._record(spec, display, True, "error", (time.monotonic() - started) * 1000, None, str(exc), actor)
            return result

    def _run_builtin(self, spec: ToolSpec, kwargs: dict[str, Any], display: str, actor: str, started: float) -> ToolResult:
        assert spec.builtin is not None
        try:
            parsed = spec.builtin(**kwargs)
            duration = (time.monotonic() - started) * 1000
            result = ToolResult(
                tool=spec.name,
                status="ok",
                stdout=str(parsed.get("summary", "")),
                parsed=parsed,
                duration_ms=duration,
                command_display=display,
                return_code=0,
            )
            self._record(spec, display, True, "ok", duration, 0, "", actor)
            return result
        except Exception as exc:
            duration = (time.monotonic() - started) * 1000
            result = ToolResult(tool=spec.name, status="error", error=str(exc), duration_ms=duration, command_display=display)
            self._record(spec, display, True, "error", duration, None, str(exc), actor)
            return result

    def _run_subprocess(self, spec: ToolSpec, argv: list[str], display: str, actor: str, started: float) -> ToolResult:
        settings = get_settings()
        timeout = min(settings.tool_timeout_seconds, int(self.policy.policy.get("max_tool_timeout_seconds", 60)))
        env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), "LANG": "C", "LC_ALL": "C"}
        for key in spec.env_vars:
            if key in os.environ:
                env[key] = os.environ[key]

        def _limits():
            if hasattr(resource, "RLIMIT_CPU"):
                resource.setrlimit(resource.RLIMIT_CPU, (settings.tool_cpu_seconds, settings.tool_cpu_seconds))
            if hasattr(resource, "RLIMIT_AS"):
                mem = settings.tool_memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            # NOTE: RLIMIT_NPROC is deliberately NOT set. It counts every process of
            # the user, not just this child, so on a normal desktop session it makes
            # legitimate multi-process tools (nmap forks, tshark) fail with "Cannot fork".

        try:
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
                preexec_fn=_limits if os.name != "nt" else None,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        except subprocess.TimeoutExpired as exc:
            duration = (time.monotonic() - started) * 1000
            result = ToolResult(tool=spec.name, status="timeout", error=f"Exceeded {timeout}s timeout", duration_ms=duration, command_display=display)
            self._record(spec, display, True, "timeout", duration, None, result.error, actor)
            return result
        except OSError as exc:
            duration = (time.monotonic() - started) * 1000
            result = ToolResult(tool=spec.name, status="error", error=str(exc), duration_ms=duration, command_display=display)
            self._record(spec, display, True, "error", duration, None, str(exc), actor)
            return result

        duration = (time.monotonic() - started) * 1000
        error_text = (proc.stderr or "")[:4000]
        status = "ok" if proc.returncode == 0 else "error"
        parsed = spec.parser(proc.stdout) if spec.parser and proc.returncode == 0 else {}
        result = ToolResult(
            tool=spec.name,
            status=status,
            stdout=(proc.stdout or "")[:200_000],
            stderr=error_text,
            return_code=proc.returncode,
            duration_ms=duration,
            command_display=display,
            parsed=parsed,
            error="" if proc.returncode == 0 else error_text[:500],
        )
        self._record(spec, display, True, status, duration, proc.returncode, result.error, actor)
        log.info(
            "tool_executed",
            extra={"tool": spec.name, "event": "tool_exec", "duration_ms": round(duration, 1), "status": status},
        )
        return result


executor = ControlledExecutor()
