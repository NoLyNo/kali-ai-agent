"""Nmap service scan adapter (XML output parsed into real hosts/services)."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_nmap_xml
from backend.tools.validators import choice, port_spec, target_ip

SPEC = ToolSpec(
    name="nmap",
    binary="nmap",
    category="active",
    passive=False,
    requires_root=False,
    description="Authorized TCP service and version enumeration",
    version_args=("--version",),
    pre_flags=("-oX", "-"),
    parser=parse_nmap_xml,
    args={
        "target": ArgRule(target_ip, required=True, is_target=True, description="Authorized IP or comma-separated IPs"),
        "ports": ArgRule(port_spec, flag="-p", default="1-1024"),
        "scan_type": ArgRule(choice(("-sT", "-sV")), default="-sV"),
        "timing": ArgRule(choice(("-T1", "-T2", "-T3", "-T4")), default="-T3"),
    },
)

HOST_DISCOVERY_SPEC = ToolSpec(
    name="nmap_host_discovery",
    binary="nmap",
    category="active",
    passive=False,
    requires_root=False,
    description="Authorized host discovery (ping scan)",
    version_args=("--version",),
    pre_flags=("-sn", "-oX", "-"),
    parser=parse_nmap_xml,
    args={
        "target": ArgRule(target_ip, required=True, is_target=True),
        "timing": ArgRule(choice(("-T1", "-T2", "-T3", "-T4")), default="-T3"),
    },
)
