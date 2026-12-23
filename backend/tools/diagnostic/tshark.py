"""TShark packet capture / protocol dissection adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_json_lines
from backend.tools.validators import positive_int, safe_text

SPEC = ToolSpec(
    name="tshark",
    binary="tshark",
    category="passive",
    passive=True,
    requires_root=True,
    description="Passive packet capture with JSON-lines output",
    version_args=("-v",),
    pre_flags=("-T", "ek"),
    parser=parse_json_lines,
    args={
        "interface": ArgRule(safe_text(64), flag="-i", required=True),
        "count": ArgRule(positive_int(10000), flag="-c", default=50),
        "duration": ArgRule(lambda v: [f"duration:{positive_int(120)(v)[0]}"], flag="-a", default=None),
        "bpf_filter": ArgRule(safe_text(200), flag="-Y", default=None),
    },
)
