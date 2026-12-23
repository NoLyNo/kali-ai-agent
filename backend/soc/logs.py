"""Log ingestion: real syslog-style parsing, normalization and deterministic detections.

Nothing is inferred beyond the log text: each event keeps its raw line as proof.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import ValidationError
from backend.database.models import Alert, SecurityEvent
from backend.soc.incidents import create_incident

MAX_LINES = 50_000
MAX_BYTES = 5 * 1024 * 1024

SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w\-./\[\]]+):?\s*(?P<msg>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSH_FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)", re.IGNORECASE)
SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)", re.IGNORECASE)
SSH_ACCEPTED_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.]+)", re.IGNORECASE)
SUDO_FAIL_RE = re.compile(r"sudo.*(authentication failure|incorrect password|NOT in sudoers)", re.IGNORECASE)
SUDO_CMD_RE = re.compile(r"sudo.*COMMAND=(?P<cmd>.+)$")

BRUTE_FORCE_THRESHOLD = 5
SUDO_FAILURE_THRESHOLD = 3


def parse_syslog_line(line: str) -> dict[str, Any] | None:
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    proc = match.group("proc")
    msg = match.group("msg").strip()
    event: dict[str, Any] = {
        "host": match.group("host"),
        "process": proc,
        "message": msg[:2000],
        "event_type": "generic",
        "severity": "info",
        "source_ip": None,
        "username": None,
        "timestamp": match.group("ts"),
    }
    if "sshd" in proc:
        if (m := SSH_FAILED_RE.search(msg)):
            event.update(event_type="ssh_failed_login", severity="medium", username=m.group("user"), source_ip=m.group("ip"))
        elif (m := SSH_INVALID_RE.search(msg)):
            event.update(event_type="ssh_invalid_user", severity="medium", username=m.group("user"), source_ip=m.group("ip"))
        elif (m := SSH_ACCEPTED_RE.search(msg)):
            event.update(event_type="ssh_login_success", severity="low", username=m.group("user"), source_ip=m.group("ip"))
    elif "sudo" in proc:
        if SUDO_FAIL_RE.search(msg):
            event.update(event_type="sudo_failure", severity="medium")
        elif (m := SUDO_CMD_RE.search(msg)):
            event.update(event_type="sudo_command", severity="low", message=m.group("cmd")[:500])
    elif any(name in proc.lower() for name in ("kernel", "audit")) and re.search(r"UFW BLOCK|DROP IN|DENY", msg):
        event.update(event_type="firewall_block", severity="info", source_ip=(IP_RE.findall(msg) or [None])[0])
    return event


def _event_severity_rank(severity: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity, 0)


def ingest_log_text(db: Session, content: str, source_name: str, actor: str = "system") -> dict[str, Any]:
    if len(content.encode("utf-8", errors="ignore")) > MAX_BYTES:
        raise ValidationError("Log file larger than the 5 MB limit", {"max_bytes": MAX_BYTES})
    lines = content.splitlines()[:MAX_LINES]
    parsed_events: list[dict[str, Any]] = []
    stored = 0
    skipped = 0
    now = datetime.now(timezone.utc)
    for line in lines:
        if not line.strip():
            continue
        parsed = parse_syslog_line(line)
        if parsed is None:
            skipped += 1
            continue
        db.add(
            SecurityEvent(
                created_at=now,
                source=source_name[:128],
                event_type=parsed["event_type"],
                severity=parsed["severity"],
                source_ip=parsed["source_ip"],
                username=parsed["username"],
                message=parsed["message"],
                raw=line[:4000],
                parsed=parsed,
            )
        )
        parsed_events.append(parsed)
        stored += 1
    db.commit()

    alerts_created = 0
    incidents_created = 0
    detections: list[dict[str, Any]] = []

    failed_by_ip = Counter(e["source_ip"] for e in parsed_events if e["event_type"] == "ssh_failed_login" and e["source_ip"])
    for ip, count in failed_by_ip.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alert = Alert(
                rule_id="E001_SSH_BRUTE_FORCE",
                title="[E001] Force brute SSH",
                description=f"{count} échecs de connexion SSH depuis {ip} dans le lot analysé ({source_name}).",
                severity="high",
                category="authentication",
                evidence={"source_ip": ip, "count": count, "source": source_name},
            )
            db.add(alert)
            db.commit()
            db.refresh(alert)
            incident = create_incident(
                db,
                title=f"Force brute SSH depuis {ip}",
                description=f"{count} échecs d'authentification SSH détectés dans les journaux {source_name}.",
                severity="high",
                source="log_detection",
                alert_ids=[alert.id],
                evidence={"source_ip": ip, "count": count},
                actor="system",
            )
            detections.append({"rule": "E001_SSH_BRUTE_FORCE", "source_ip": ip, "count": count, "alert_id": alert.id, "incident_id": incident.id})
            alerts_created += 1
            incidents_created += 1

    sudo_failures = sum(1 for e in parsed_events if e["event_type"] == "sudo_failure")
    if sudo_failures >= SUDO_FAILURE_THRESHOLD:
        alert = Alert(
            rule_id="E002_SUDO_FAILURES",
            title="[E002] Échecs sudo répétés",
            description=f"{sudo_failures} échecs d'élévation de privilèges dans {source_name}.",
            severity="medium",
            category="authentication",
            evidence={"count": sudo_failures, "source": source_name},
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        incident = create_incident(
            db,
            title="Échecs sudo répétés",
            description=f"{sudo_failures} tentatives d'élévation de privilèges en échec ({source_name}).",
            severity="medium",
            source="log_detection",
            alert_ids=[alert.id],
            actor="system",
        )
        detections.append({"rule": "E002_SUDO_FAILURES", "count": sudo_failures, "alert_id": alert.id, "incident_id": incident.id})
        alerts_created += 1
        incidents_created += 1

    successful_from_bruteforce = [
        e for e in parsed_events
        if e["event_type"] == "ssh_login_success" and e["source_ip"] in failed_by_ip
    ]
    for event in successful_from_bruteforce[:5]:
        alert = Alert(
            rule_id="E003_SUCCESS_AFTER_FAILURES",
            title="[E003] Connexion réussie après échecs",
            description=f"Connexion SSH réussie pour {event['username']} depuis {event['source_ip']} après des échecs.",
            severity="critical",
            category="authentication",
            evidence={"source_ip": event["source_ip"], "username": event["username"]},
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        create_incident(
            db,
            title=f"Connexion SSH suspecte après échecs ({event['source_ip']})",
            description="Succès d'authentification après plusieurs échecs : compromission possible.",
            severity="critical",
            source="log_detection",
            alert_ids=[alert.id],
            actor="system",
        )
        detections.append({"rule": "E003_SUCCESS_AFTER_FAILURES", "source_ip": event["source_ip"], "alert_id": alert.id})
        alerts_created += 1
        incidents_created += 1

    by_type = Counter(e["event_type"] for e in parsed_events)
    worst = max((e["severity"] for e in parsed_events), key=_event_severity_rank, default="info")
    return {
        "source": source_name,
        "lines_read": len(lines),
        "imported": stored,
        "skipped": skipped,
        "by_type": dict(by_type),
        "worst_severity": worst,
        "alerts_created": alerts_created,
        "incidents_created": incidents_created,
        "detections": detections,
        "note": "Seules les lignes au format syslog reconnu sont importées ; les autres sont comptées comme ignorées.",
    }
