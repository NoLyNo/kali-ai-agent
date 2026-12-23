"""testssl.sh TLS/SSL configuration audit adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_testssl
from backend.tools.validators import target_endpoint

SPEC = ToolSpec(
    name="testssl.sh",
    binary="testssl.sh",
    category="active",
    passive=False,
    requires_root=False,
    description="TLS/SSL configuration and cipher audit on an authorized endpoint",
    version_args=("--version",),
    pre_flags=("--color", "off"),
    parser=parse_testssl,
    args={
        "target": ArgRule(lambda v: target_endpoint(v), required=True, is_target=True),
    },
)
