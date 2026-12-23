"""Curated MITRE ATT&CK technique catalog used to label our real observations.

Only techniques relevant to what this platform can actually observe or hypothesize
are included. Labels are descriptive metadata - they are never presented as proof
of an attack.
"""

from __future__ import annotations

import re
from typing import Any

TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

TECHNIQUES: dict[str, dict[str, Any]] = {
    "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance", "url": "https://attack.mitre.org/techniques/T1595/"},
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery", "url": "https://attack.mitre.org/techniques/T1046/"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "url": "https://attack.mitre.org/techniques/T1190/"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access", "url": "https://attack.mitre.org/techniques/T1110/"},
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access / Persistence", "url": "https://attack.mitre.org/techniques/T1078/"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement", "url": "https://attack.mitre.org/techniques/T1021/"},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "Lateral Movement", "url": "https://attack.mitre.org/techniques/T1021/001/"},
    "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement", "url": "https://attack.mitre.org/techniques/T1021/002/"},
    "T1021.004": {"name": "SSH", "tactic": "Lateral Movement", "url": "https://attack.mitre.org/techniques/T1021/004/"},
    "T1040": {"name": "Network Sniffing", "tactic": "Credential Access / Discovery", "url": "https://attack.mitre.org/techniques/T1040/"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution", "url": "https://attack.mitre.org/techniques/T1059/"},
    "T1203": {"name": "Exploitation for Client Execution", "tactic": "Execution", "url": "https://attack.mitre.org/techniques/T1203/"},
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation", "url": "https://attack.mitre.org/techniques/T1548/"},
    "T1602": {"name": "Data from Configuration Repository", "tactic": "Collection", "url": "https://attack.mitre.org/techniques/T1602/"},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion", "url": "https://attack.mitre.org/techniques/T1562/"},
}


def extract_id(text: str | None) -> str | None:
    if not text:
        return None
    match = TECHNIQUE_ID_RE.search(text)
    return match.group(0) if match else None


def lookup(technique: str | None) -> dict[str, Any] | None:
    technique_id = extract_id(technique)
    if not technique_id:
        return None
    info = TECHNIQUES.get(technique_id)
    if info is None:
        return {"id": technique_id, "name": "Technique hors catalogue local", "tactic": "Inconnue", "url": f"https://attack.mitre.org/techniques/{technique_id.split('.')[0]}/"}
    return {"id": technique_id, **info}


def catalog(query: str | None = None) -> list[dict[str, Any]]:
    items = [{"id": key, **value} for key, value in sorted(TECHNIQUES.items())]
    if query:
        needle = query.lower()
        items = [i for i in items if needle in i["id"].lower() or needle in i["name"].lower() or needle in i["tactic"].lower()]
    return items
