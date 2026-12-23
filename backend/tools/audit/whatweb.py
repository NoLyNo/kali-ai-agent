"""WhatWeb web technology fingerprinting adapter."""

from backend.tools.base import ArgRule, ToolSpec
from backend.tools.parsers import parse_whatweb
from backend.tools.validators import target_endpoint

SPEC = ToolSpec(
    name="whatweb",
    binary="whatweb",
    category="active",
    passive=False,
    requires_root=False,
    description="Web technology identification on an authorized endpoint",
    version_args=("--version",),
    parser=parse_whatweb,
    args={
        "target": ArgRule(target_endpoint, required=True, is_target=True),
    },
)
