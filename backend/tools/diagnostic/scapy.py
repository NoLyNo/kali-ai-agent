"""Scapy adapter — only enabled when scapy is installed and privileges permit."""

from __future__ import annotations

import sys
import time
from typing import Any

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import positive_int, safe_text


def scapy_sniff(interface: str, count: int = 20, timeout: int = 5, bpf_filter: str | None = None) -> dict[str, Any]:
    from scapy.all import sniff  # lazy import: keeps memory low on 8 GB hosts

    packets = sniff(iface=interface, count=count, timeout=timeout, filter=bpf_filter)
    summaries = [f"{p.summary()}"[:300] for p in packets]
    return {
        "summary": f"Captured {len(summaries)} packets on {interface}",
        "source": "scapy",
        "interface": interface,
        "packets": summaries,
        "count": len(summaries),
        "captured_at": time.time(),
    }


SPEC = ToolSpec(
    name="scapy",
    binary=sys.executable,
    category="passive",
    passive=True,
    requires_root=True,
    description="Passive packet sniffing via Scapy (requires scapy + root)",
    version_args=("-c", "import scapy,sys; print(scapy.__version__)"),
    builtin=scapy_sniff,
    args={
        "interface": ArgRule(safe_text(64), required=True),
        "count": ArgRule(positive_int(1000), default=20),
        "timeout": ArgRule(positive_int(60), default=5),
        "bpf_filter": ArgRule(safe_text(200), default=None),
    },
)
