"""Suricata offline pcap / EVE JSON analysis adapter."""

from __future__ import annotations

import json
import subprocess
from typing import Any

from backend.core.config import DATA_DIR
from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import safe_text
from backend.tools.monitoring.zeek import _pcap_path

EVE_LOG = DATA_DIR / "suricata_eve.json"


def suricata_analyze_pcap(pcap: str) -> dict[str, Any]:
    path = _pcap_path(pcap)
    EVE_LOG.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["suricata", "-r", str(path), "-l", str(DATA_DIR)],
        capture_output=True,
        text=True,
        timeout=25,
        shell=False,
        check=False,
    )
    events: list[dict[str, Any]] = []
    eve = DATA_DIR / "eve.json"
    if eve.is_file():
        for line in eve.read_text(encoding="utf-8", errors="replace").splitlines()[-2000:]:
            if line.strip().startswith("{"):
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return {
        "summary": f"Suricata processed {path.name} ({len(events)} EVE events)",
        "source": "suricata",
        "return_code": proc.returncode,
        "stderr": proc.stderr[:1000],
        "events": events,
    }


SPEC = ToolSpec(
    name="suricata",
    binary="suricata",
    category="passive",
    passive=True,
    requires_root=False,
    description="Offline Suricata IDS pcap analysis (EVE JSON)",
    version_args=("--version",),
    builtin=suricata_analyze_pcap,
    args={"pcap": ArgRule(safe_text(120), required=True)},
)
