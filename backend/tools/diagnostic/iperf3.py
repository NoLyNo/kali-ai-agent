"""iperf3 throughput measurement adapter (client mode, authorized target only)."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.validators import choice, positive_int, target_ip

SPEC = ToolSpec(
    name="iperf3",
    binary="iperf3",
    category="active",
    passive=False,
    requires_root=False,
    description="Authorized TCP/UDP throughput measurement",
    version_args=("--version",),
    pre_flags=("--client", "--json"),
    args={
        "target": ArgRule(target_ip, required=True, is_target=True),
        "port": ArgRule(positive_int(65535), flag="-p", default=5201),
        "duration": ArgRule(positive_int(30), flag="-t", default=5),
    },
)
