"""Zeek offline pcap analysis adapter (no resident daemon on 8 GB hosts)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from backend.core.config import DATA_DIR
from backend.core.errors import ValidationError
from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_json_lines
from backend.tools.validators import safe_text

PCAP_DIR = DATA_DIR / "pcaps"


def _pcap_path(filename: str) -> Path:
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".pcap"):
        raise ValidationError("Invalid pcap filename", {"filename": filename})
    path = (PCAP_DIR / filename).resolve()
    if not path.is_file():
        raise ValidationError("Pcap file not found", {"filename": filename})
    return path


def zeek_analyze_pcap(pcap: str) -> dict[str, Any]:
    path = _pcap_path(pcap)
    proc = subprocess.run(
        ["zeek", "-r", str(path), "json"],
        capture_output=True,
        text=True,
        timeout=25,
        shell=False,
        check=False,
        cwd=str(DATA_DIR),
    )
    records = []
    log_dir = DATA_DIR / "zeek_logs"
    for logfile in log_dir.glob("*.log"):
        pass  # Zeek JSON logs are read from stdout when available
    for line in proc.stdout.splitlines():
        if line.strip().startswith("{"):
            import json

            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return {
        "summary": f"Zeek processed {path.name} ({len(records)} JSON records)",
        "source": "zeek",
        "return_code": proc.returncode,
        "stderr": proc.stderr[:1000],
        "records": records,
    }


SPEC = ToolSpec(
    name="zeek",
    binary="zeek",
    category="passive",
    passive=True,
    requires_root=False,
    description="Offline Zeek pcap analysis (JSON logs)",
    version_args=("--version",),
    builtin=zeek_analyze_pcap,
    args={"pcap": ArgRule(safe_text(120), required=True)},
)
