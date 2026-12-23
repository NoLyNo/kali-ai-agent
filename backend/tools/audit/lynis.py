"""Lynis local host hardening audit adapter."""

from backend.tools.base import ToolSpec
from backend.tools.parsers import parse_lynis

SPEC = ToolSpec(
    name="lynis",
    binary="lynis",
    category="passive",
    passive=True,
    requires_root=False,
    description="Local UNIX/Linux system hardening audit",
    version_args=("--version",),
    pre_flags=("audit", "system", "--quick", "--no-log"),
    parser=parse_lynis,
)
