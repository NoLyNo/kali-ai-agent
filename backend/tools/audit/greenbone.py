"""Greenbone/OpenVAS adapter (read-only GMP tasks, no credentials in argv)."""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from backend.core.errors import ToolUnavailable
from backend.tools.base import ToolSpec


def greenbone_tasks() -> dict[str, Any]:
    binary = shutil.which("gvm-cli")
    if binary is None:
        raise ToolUnavailable("gvm-cli not installed")
    connection = os.environ.get("GVM_CLI_CONNECTION", "tls")
    proc = subprocess.run(
        [binary, connection, "--xml=<get_tasks/>"],
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        raise ToolUnavailable(f"GMP query failed: {proc.stderr[:300]}")
    tasks: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(proc.stdout)
        for task in root.findall(".//task"):
            name = task.findtext("name")
            if name:
                tasks.append({"name": name, "id": task.get("id")})
    except ET.ParseError:
        pass
    return {"summary": f"{len(tasks)} GMP tasks", "source": "greenbone/gvm-cli", "tasks": tasks}


SPEC = ToolSpec(
    name="greenbone",
    binary="gvm-cli",
    category="passive",
    passive=True,
    requires_root=False,
    description="Read-only Greenbone/OpenVAS task inventory via GMP (no secrets in argv)",
    version_args=("--version",),
    builtin=greenbone_tasks,
)
