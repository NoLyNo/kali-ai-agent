"""Tcpdump capture adapter (text output, strictly bounded)."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import positive_int, safe_text

SPEC = ToolSpec(
    name="tcpdump",
    binary="tcpdump",
    category="passive",
    passive=True,
    requires_root=True,
    description="Passive packet capture to stdout (limited count)",
    version_args=("--version",),
    args={
        "interface": ArgRule(safe_text(64), flag="-i", required=True),
        "count": ArgRule(positive_int(1000), flag="-c", default=20),
        "bpf_filter": ArgRule(safe_text(200), default=None),
    },
)
