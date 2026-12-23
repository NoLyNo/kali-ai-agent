"""Interface collection: real for local addresses (psutil), unavailable remotely.

Remote interface discovery would need SNMP walk / LLDP data that is not
available on this deployment - it is declared, never invented.
"""

from __future__ import annotations

import socket
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import DeviceInterface, Host


def is_local_address(ip: str) -> bool:
    for addresses in psutil.net_if_addrs().values():
        for address in addresses:
            if address.address == ip:
                return True
    return False


def collect_interfaces(db: Session, host_id: str, actor: str = "system") -> dict[str, Any]:
    host = db.get(Host, host_id)
    if host is None:
        raise NotFound("Host not found", {"host_id": host_id})
    if not is_local_address(host.ip):
        return {
            "status": "unavailable",
            "reason": "Interfaces distantes non collectables : snmpwalk/LLDP non disponibles sur ce déploiement (aucune donnée inventée).",
            "interfaces": 0,
        }

    collected = []
    for name, addresses in psutil.net_if_addrs().items():
        ips = [a.address for a in addresses if a.family == socket.AF_INET]
        mac = next((a.address for a in addresses if a.family == getattr(psutil, "AF_LINK", None)), None)
        stats = psutil.net_if_stats().get(name)
        status = "up" if stats and stats.isup else "down"
        row = db.query(DeviceInterface).filter(DeviceInterface.host_id == host.id, DeviceInterface.name == name).first()
        if row is None:
            row = DeviceInterface(host_id=host.id, name=name)
            db.add(row)
        row.mac = mac
        row.ip_addresses = ips
        row.status = status
        row.source = "psutil"
        row.last_seen = datetime.now(timezone.utc)
        collected.append({"name": name, "ips": ips, "mac": mac, "status": status})
    db.commit()
    return {"status": "ok", "interfaces": len(collected), "source": "psutil (hôte local)", "actor": actor}
