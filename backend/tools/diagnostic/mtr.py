"""MTR path diagnostics adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import choice, positive_int, target_endpoint

SPEC = ToolSpec(
    name="mtr",
    binary="mtr",
    category="active",
    passive=False,
    requires_root=False,
    description="Combined traceroute/ping diagnostics to an authorized host",
    version_args=("--version",),
    pre_flags=("--report", "--report-cycles"),
    parser=None,
    args={
        "cycles": ArgRule(positive_int(20), default=3),
        "target": ArgRule(target_endpoint, required=True, is_target=True),
        "max_hops": ArgRule(positive_int(30), flag="-m", default=10),
    },
)
