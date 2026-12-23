"""Psutil local host monitoring adapter."""

from backend.tools.base import ToolSpec
from backend.tools.builtin import local_host_inventory

SPEC = ToolSpec(
    name="psutil",
    binary=__import__("sys").executable,
    category="passive",
    passive=True,
    requires_root=False,
    description="Local CPU, memory and network interface inventory",
    version_args=("-c", "import psutil;print(psutil.__version__)"),
    builtin=local_host_inventory,
)
