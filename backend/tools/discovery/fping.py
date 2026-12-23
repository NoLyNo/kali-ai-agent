"""fping availability discovery adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_fping
from backend.tools.validators import positive_int, target_ip

SPEC = ToolSpec(
    name="fping",
    binary="fping",
    category="active",
    passive=False,
    requires_root=False,
    description="ICMP reachability sweep on authorized hosts",
    version_args=("-v",),
    pre_flags=("-a", "-u", "-q"),
    parser=parse_fping,
    args={
        "target": ArgRule(target_ip, required=True, is_target=True),
        "retries": ArgRule(positive_int(5), flag="-r", default=1),
    },
)
