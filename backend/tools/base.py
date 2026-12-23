"""Declarative specification for controlled tools and their results."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from backend.core.errors import ToolUnavailable, ValidationError
from backend.tools.validators import safe_text

ArgValidator = Callable[[Any], list[str]]
Parser = Callable[[str], dict[str, Any]]
Builtin = Callable[..., dict[str, Any]]


@dataclass(frozen=True)
class ArgRule:
    validator: ArgValidator
    flag: str | None = None
    required: bool = False
    default: Any = None
    is_target: bool = False
    description: str = ""


@dataclass
class ToolSpec:
    name: str
    binary: str
    category: str  # passive | active | config_read | config_write
    description: str
    passive: bool = False
    requires_root: bool = False
    version_args: tuple[str, ...] = ("--version",)
    args: dict[str, ArgRule] = field(default_factory=dict)
    parser: Parser | None = None
    builtin: Builtin | None = None
    pre_flags: tuple[str, ...] = ()
    env_vars: tuple[str, ...] = ()

    def is_installed(self) -> bool:
        if self.builtin is not None:
            return True
        return shutil.which(self.binary) is not None

    def detect_version(self) -> tuple[bool, str, str]:
        """Return (available, version_string, reason)."""
        if self.builtin is not None:
            return True, "builtin", ""
        path = shutil.which(self.binary)
        if path is None:
            return False, "", f"Binary '{self.binary}' not found in PATH"
        try:
            proc = subprocess.run(
                [path, *self.version_args],
                capture_output=True,
                text=True,
                timeout=4,
                shell=False,
                check=False,
            )
            output = (proc.stdout or proc.stderr).strip().splitlines()
            version = output[0][:160] if output else "(no version output)"
            return True, version, ""
        except (OSError, subprocess.TimeoutExpired) as exc:
            return True, "", f"Installed at {path} but version check failed: {exc}"

    def build_argv(self, kwargs: dict[str, Any]) -> tuple[list[str], list[str]]:
        """Validate arguments and return (argv, target_values)."""
        unknown = set(kwargs) - set(self.args)
        if unknown:
            raise ValidationError("Unknown tool argument", {"tool": self.name, "unknown": sorted(unknown)})
        argv: list[str] = [self.binary, *self.pre_flags]
        targets: list[str] = []
        for key, rule in self.args.items():
            value = kwargs.get(key, rule.default)
            if value is None and not rule.required:
                continue
            if value is None and rule.required:
                raise ValidationError("Missing required argument", {"tool": self.name, "argument": key})
            tokens = rule.validator(value)
            if rule.flag:
                argv.append(rule.flag)
            argv.extend(tokens)
            if rule.is_target:
                targets.extend(tokens)
        return argv, targets

    def check_permissions(self) -> tuple[bool, str]:
        if not self.requires_root:
            return True, ""
        import os

        if hasattr(os, "geteuid"):
            if os.geteuid() == 0:
                return True, ""
            return False, "This tool requires root/RAW_SOCKET privileges (Kali Linux)"
        return False, "This tool requires Linux root privileges; current host is Windows (no raw sockets)"


@dataclass
class ToolResult:
    tool: str
    status: str  # ok | unavailable | denied | error | timeout
    stdout: str = ""
    stderr: str = ""
    return_code: int | None = None
    duration_ms: float = 0.0
    command_display: str = ""
    parsed: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "return_code": self.return_code,
            "duration_ms": self.duration_ms,
            "command_display": self.command_display,
            "parsed": self.parsed,
            "error": self.error,
            "created_at": self.created_at.isoformat(),
        }


__all__ = ["ArgRule", "ToolResult", "ToolSpec", "safe_text"]
