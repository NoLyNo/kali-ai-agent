"""Dynamic tool detection in PATH, merged with the whitelisted registry.

A tool found in PATH but without a ToolSpec is reported as "détecté, non piloté"
- it is never executed through a guessed command line.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

# Illustrative detection list (never an assumption that they are installed).
DETECTION_LIST: tuple[str, ...] = (
    "nmap", "arp-scan", "tshark", "tcpdump", "masscan", "nikto", "sqlmap", "hydra",
    "netexec", "nxc", "responder", "enum4linux", "dnsrecon", "gobuster", "dirb",
    "john", "hashcat", "aircrack-ng", "msfconsole", "wireshark", "whois", "whatweb",
    "testssl.sh", "wfuzz", "searchsploit", "ffuf", "nuclei", "amass", "theharvester",
    "snmpwalk", "snmpget", "ssh", "openssl", "hping3", "nc", "socat",
)

VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
VERSION_TIMEOUT_SECONDS = 3

_last_scan: dict[str, Any] = {}


def _version(binary_path: str) -> str | None:
    """Tolerant version extraction - None when the tool does not answer --version."""
    try:
        proc = subprocess.run([binary_path, "--version"], capture_output=True, text=True, timeout=VERSION_TIMEOUT_SECONDS, shell=False, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = f"{proc.stdout}\n{proc.stderr}"
    match = VERSION_RE.search(text)
    return match.group(0) if match else None


def scan_path(with_versions: bool = True) -> list[dict[str, Any]]:
    """Look for every known name in PATH (bounded, read-only)."""
    found = []
    for name in DETECTION_LIST:
        path = shutil.which(name)
        found.append(
            {
                "name": name,
                "found": path is not None,
                "path": path,
                "version": _version(path) if path and with_versions else None,
            }
        )
    return found


def detect_all(db: Session) -> dict[str, Any]:
    """Merge the PATH scan with the registered ToolSpec status (one real result)."""
    from backend.tools.registry import tool_registry

    registry_status = tool_registry.status()
    scanned = scan_path()
    by_name = {entry["name"]: entry for entry in scanned}

    tools: list[dict[str, Any]] = []
    for status in registry_status:
        binary = status["binary"]
        path_entry = by_name.get(binary) or by_name.get(status["name"])
        tools.append(
            {
                "tool_id": status["name"],
                "binary": binary,
                "available": status["available"],
                "version": status["version"] or (path_entry or {}).get("version"),
                "reason": status["reason"],
                "pilotable": True,
                "path": (path_entry or {}).get("path"),
                "team": None,
            }
        )
    registered_binaries = {status["binary"] for status in registry_status}
    for entry in scanned:
        if not entry["found"] or entry["name"] in registered_binaries:
            continue
        tools.append(
            {
                "tool_id": entry["name"],
                "binary": entry["name"],
                "available": True,
                "version": entry["version"],
                "reason": "Détecté dans le PATH, aucun spec d'exécution enregistré : non pilotable depuis la plateforme.",
                "pilotable": False,
                "path": entry["path"],
                "team": None,
            }
        )

    from backend.tools.manager import TOOL_METADATA

    for tool in tools:
        if tool["pilotable"]:
            tool["team"] = TOOL_METADATA.get(tool["tool_id"], {}).get("team", "core")

    result = {
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "total": len(tools),
            "available": sum(1 for t in tools if t["available"]),
            "pilotable": sum(1 for t in tools if t["pilotable"]),
            "kali_tools_found": sum(1 for entry in scanned if entry["found"]),
        },
        "tools": sorted(tools, key=lambda t: (not t["available"], t["tool_id"])),
        "note": "Détection réelle dans le PATH + registre en liste blanche. Aucune installation automatique ; un outil non piloté n'est jamais exécuté par une ligne de commande devinée.",
    }
    _last_scan.clear()
    _last_scan.update(result)
    return result


def last_detection() -> dict[str, Any]:
    return dict(_last_scan) if _last_scan else {"detected_at": None, "tools": [], "counts": {}, "note": "Aucune détection depuis le démarrage : lancez POST /tools/detect."}
