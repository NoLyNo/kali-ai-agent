"""Traceroute topology adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_traceroute
from backend.tools.validators import positive_int, target_endpoint

SPEC = ToolSpec(
    name="traceroute",
    binary="traceroute",
    category="active",
    passive=False,
    requires_root=False,
    description="Path discovery to an authorized endpoint",
    version_args=("--version",),
    parser=parse_traceroute,
    args={
        "target": ArgRule(target_endpoint, required=True, is_target=True),
        "max_hops": ArgRule(positive_int(30), flag="-m", default=10),
    },
)
