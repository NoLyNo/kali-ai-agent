"""Nikto web server audit adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_nikto
from backend.tools.validators import target_endpoint

SPEC = ToolSpec(
    name="nikto",
    binary="nikto",
    category="active",
    passive=False,
    requires_root=False,
    description="Web server misconfiguration audit on an authorized endpoint",
    version_args=("-Version",),
    parser=parse_nikto,
    args={
        "target": ArgRule(target_endpoint, required=True, is_target=True),
    },
)
