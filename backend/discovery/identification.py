"""Device identification from real evidence (open services, known vendor, OS hints).

Heuristic and documented: a device type is only claimed when a service pattern
supports it, otherwise UNKNOWN. The vendor is never guessed without an OUI
database - it comes from discovery sources that provide it.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import DeviceIdentificationHistory, Host, Service

DEVICE_TYPES = (
    "router", "switch", "firewall", "linux_server", "windows_server", "workstation",
    "laptop", "printer", "access_point", "nas", "virtual_machine", "iot", "unknown",
)

WINDOWS_PORTS = {135, 139, 445, 3389}
ADMIN_PORTS = {22, 23, 161, 443, 8443}


def infer_device_type(ports: set[int]) -> dict[str, Any]:
    """Deterministic mapping from observed ports to a device type + evidence."""
    if ports & {631, 9100, 515}:
        return {"device_type": "printer", "matched": sorted(ports & {631, 9100, 515}), "os_guess": None, "confidence": 0.7}
    if ports & WINDOWS_PORTS:
        matched = sorted(ports & WINDOWS_PORTS)
        server_like = bool(ports & {80, 443, 22}) or len(ports) >= 4
        return {
            "device_type": "windows_server" if server_like else "workstation",
            "matched": matched,
            "os_guess": "Windows",
            "confidence": 0.6 if server_like else 0.5,
        }
    if 161 in ports and 23 in ports:
        return {"device_type": "switch", "matched": sorted(ports & {161, 23}), "os_guess": None, "confidence": 0.55}
    if 161 in ports and 53 in ports:
        return {"device_type": "router", "matched": sorted(ports & {161, 53}), "os_guess": None, "confidence": 0.55}
    if 161 in ports and ports & {443, 8443}:
        return {"device_type": "firewall", "matched": sorted(ports & {161, 443, 8443}), "os_guess": None, "confidence": 0.5}
    if ports & {2049, 5000}:
        return {"device_type": "nas", "matched": sorted(ports & {2049, 5000}), "os_guess": None, "confidence": 0.6}
    if 22 in ports or ports & {80, 443}:
        return {"device_type": "linux_server", "matched": sorted(ports & ADMIN_PORTS), "os_guess": "Linux", "confidence": 0.45}
    if ports:
        return {"device_type": "unknown", "matched": sorted(ports), "os_guess": None, "confidence": 0.2}
    return {"device_type": "unknown", "matched": [], "os_guess": None, "confidence": 0.0}


def identify_host(db: Session, host_id: str, actor: str = "system") -> dict[str, Any]:
    host = db.get(Host, host_id)
    if host is None:
        raise NotFound("Host not found", {"host_id": host_id})
    ports = {s.port for s in db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()}
    inference = infer_device_type(ports)

    # OS only from real signals: port pattern or a previously collected nmap guess.
    os_guess = inference["os_guess"] or host.os_guess
    host.device_type = inference["device_type"]
    host.os_guess = os_guess
    host.identification_status = "identified" if inference["device_type"] != "unknown" else "unknown"
    host.confidence = inference["confidence"]
    db.commit()

    history = DeviceIdentificationHistory(
        host_id=host.id,
        device_type=inference["device_type"],
        os_guess=os_guess,
        vendor=host.vendor,
        confidence=inference["confidence"],
        evidence={"open_ports": sorted(ports), "matched_ports": inference["matched"], "basis": "service_ports_heuristic"},
        actor=actor,
    )
    db.add(history)
    db.commit()
    db.refresh(history)
    return {
        "host_id": host.id,
        "ip": host.ip,
        "device_type": host.device_type,
        "os_guess": host.os_guess,
        "vendor": host.vendor,
        "identification_status": host.identification_status,
        "confidence": host.confidence,
        "matched_ports": inference["matched"],
        "history_id": history.id,
        "note": "Identification heuristique fondée sur les services réellement observés ; UNKNOWN si aucune preuve.",
    }


def identification_history(db: Session, host_id: str, limit: int = 50) -> list[dict[str, Any]]:
    rows = (
        db.query(DeviceIdentificationHistory)
        .filter(DeviceIdentificationHistory.host_id == host_id)
        .order_by(DeviceIdentificationHistory.identified_at.desc())
        .limit(min(max(1, limit), 200))
        .all()
    )
    return [
        {"id": r.id, "at": r.identified_at, "device_type": r.device_type, "os_guess": r.os_guess, "vendor": r.vendor, "confidence": r.confidence, "evidence": r.evidence, "actor": r.actor}
        for r in rows
    ]
