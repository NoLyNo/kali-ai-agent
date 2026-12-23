"""Nmap NSE scripted auditing adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_nmap_xml
from backend.tools.validators import choice, port_spec, safe_text, target_ip

SPEC = ToolSpec(
    name="nmap-nse",
    binary="nmap",
    category="active",
    passive=False,
    requires_root=False,
    description="Nmap Scripting Engine audits on authorized hosts",
    version_args=("--version",),
    pre_flags=("-oX", "-", "--script"),
    parser=parse_nmap_xml,
    args={
        "script": ArgRule(safe_text(64), default="safe"),
        "target": ArgRule(target_ip, required=True, is_target=True),
        "ports": ArgRule(port_spec, flag="-p", default="1-1024"),
    },
)
