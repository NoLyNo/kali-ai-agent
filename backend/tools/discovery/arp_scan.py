"""arp-scan adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_arp_scan
from backend.tools.validators import positive_int, target_cidr, target_ip

SPEC = ToolSpec(
    name="arp-scan",
    binary="arp-scan",
    category="active",
    passive=False,
    requires_root=True,
    description="ARP scanning on authorized IPv4 range",
    version_args=("--version",),
    parser=parse_arp_scan,
    args={
        "target": ArgRule(lambda v: target_cidr(v) if "/" in v else target_ip(v), required=True, is_target=True),
        "retry": ArgRule(positive_int(5), flag="--retry", default=1),
    },
)
