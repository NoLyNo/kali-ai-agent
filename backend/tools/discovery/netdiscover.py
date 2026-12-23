"""Netdiscover active ARP reconnaissance adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_netdiscover
from backend.tools.validators import positive_int, target_cidr

SPEC = ToolSpec(
    name="netdiscover",
    binary="netdiscover",
    category="active",
    passive=False,
    requires_root=True,
    description="ARP-based host discovery on authorized network ranges",
    version_args=("-h",),
    pre_flags=("-r",),
    parser=parse_netdiscover,
    args={
        "target": ArgRule(target_cidr, required=True, is_target=True),
        "count": ArgRule(positive_int(20), flag="-c", default=1),
    },
)
