"""Configuration collection functions invoked only through the controlled executor."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from backend.backups.adapters import adapter_command, get_adapter
from backend.core.config import BACKUP_DIR
from backend.core.errors import ToolUnavailable, ValidationError

SEED_DIR = BACKUP_DIR / "seeds"


def ssh_config_read(target: str, username: str, vendor: str, config_type: str = "running-config", port: int = 22) -> dict[str, Any]:
    """Read-only vendor configuration over SSH using key-based auth from env only."""
    key_path = os.environ.get("BACKUP_SSH_KEY", "")
    if not key_path or not Path(key_path).is_file():
        raise ToolUnavailable("BACKUP_SSH_KEY not configured or missing (key-based SSH auth required)")
    ssh_bin = shutil.which("ssh")
    if ssh_bin is None:
        raise ToolUnavailable("OpenSSH client 'ssh' not installed")
    adapter = get_adapter(vendor)
    command = adapter_command(adapter, config_type)
    known_hosts = os.environ.get("BACKUP_SSH_KNOWN_HOSTS", "")
    argv = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectFailed=2",
    ]
    if known_hosts:
        argv.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    argv.extend(["-i", key_path, "-p", str(port), f"{username}@{target}", command])
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=20, shell=False, check=False)
    if proc.returncode != 0:
        raise ToolUnavailable(f"SSH config collection failed (code {proc.returncode}): {proc.stderr[:400]}")
    text = proc.stdout[:500_000]
    return {
        "summary": f"Collected {config_type} from {target} via {adapter.vendor}",
        "source": "ssh",
        "vendor": adapter.vendor,
        "config_type": config_type,
        "command": command,
        "config_text": text,
        "byte_size": len(text.encode("utf-8")),
    }


def local_config_read(filename: str) -> dict[str, Any]:
    """Import a real local configuration file placed in backups/seeds/."""
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith((".conf", ".cfg", ".txt")):
        raise ValidationError("Invalid seed config filename", {"filename": filename})
    SEED_DIR.mkdir(parents=True, exist_ok=True)
    path = (SEED_DIR / filename).resolve()
    if not path.is_file():
        raise ToolUnavailable("Seed configuration file not found", {"filename": filename})
    text = path.read_text(encoding="utf-8", errors="replace")[:500_000]
    return {
        "summary": f"Imported local configuration {filename}",
        "source": "local_file",
        "vendor": "generic",
        "config_type": "running-config",
        "config_text": text,
        "byte_size": len(text.encode("utf-8")),
    }
