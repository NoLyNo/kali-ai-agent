"""Multi-source discovery engine: merge dated observations into one inventory.

Every observation keeps its source and timestamp. A device is only "identified"
when a real attribute (vendor/hostname) supports it - an IP alone stays unknown.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import DeviceDiscoverySource, DeviceObservation
from backend.network.ip_utils import assert_authorized_target
from backend.network.topology import upsert_host
from backend.security.policy import PolicyGuard
from backend.tools.registry import tool_registry

ARP_TOOLS = ("local_arp_table", "arp-scan", "netdiscover")
ICMP_TOOLS = ("fping", "nmap_host_discovery")
TCP_SAFE_PORTS = (22, 80, 443)
MAX_TCP_HOSTS = 32


def _excluded_networks(exclusions: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for raw in exclusions or []:
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return nets


def _is_excluded(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def merge_observations(observations: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Merge per-source observations into one device record per IP (deduplication)."""
    merged: dict[str, dict[str, Any]] = {}
    for obs in observations:
        ip = obs.get("ip")
        if not ip:
            continue
        entry = merged.setdefault(ip, {"sources": set(), "mac": None, "hostname": None, "vendor": None, "ports": set()})
        entry["sources"].add(obs.get("source", "unknown"))
        for field in ("mac", "hostname", "vendor"):
            if obs.get(field) and not entry[field]:
                entry[field] = obs[field]
        entry["ports"].update(obs.get("ports") or [])
    for entry in merged.values():
        entry["source_count"] = len(entry["sources"])
        entry["confidence"] = round(min(0.95, 0.4 + 0.15 * entry["source_count"]), 2)
        if entry["vendor"] or entry["hostname"]:
            entry["identification_status"] = "identified"
        elif entry["mac"]:
            entry["identification_status"] = "uncertain"
        else:
            entry["identification_status"] = "unknown"
    return merged


def _run_tool(db: Session, tool: str, kwargs: dict[str, Any], actor: str, attempts: list[dict[str, Any]]):
    info = next((t for t in tool_registry.status() if t["name"] == tool), None)
    if info is None or not info["available"]:
        attempts.append({"tool": tool, "status": "unavailable", "reason": (info or {}).get("reason", "not registered")})
        return None
    result = tool_registry.execute(tool, kwargs, actor=actor, db=db)
    attempts.append({"tool": tool, "status": result.status, "error": (result.error or "")[:200]})
    return result if result.status == "ok" else None


def run_discovery(
    db: Session,
    *,
    target: str,
    methods: list[str] | None = None,
    exclusions: list[str] | None = None,
    actor: str = "system",
    job_id: str | None = None,
) -> dict[str, Any]:
    ips = assert_authorized_target(target, db=db)
    excluded_nets = _excluded_networks(exclusions or [])
    authorized = [ip for ip in ips if not _is_excluded(ip, excluded_nets)]
    selected = set(methods or ["arp", "icmp"])
    raw: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []

    if "arp" in selected:
        for tool in ARP_TOOLS:
            kwargs = {} if tool == "local_arp_table" else {"target": target}
            result = _run_tool(db, tool, kwargs, actor, attempts)
            if result is None:
                continue
            for host in result.parsed.get("hosts", []):
                if host.get("ip") in authorized:
                    raw.append({"ip": host["ip"], "source": "arp", "mac": host.get("mac"), "hostname": host.get("hostname"), "vendor": host.get("vendor")})

    if "icmp" in selected:
        for tool in ICMP_TOOLS:
            result = _run_tool(db, tool, {"target": target}, actor, attempts)
            if result is None:
                continue
            for host in result.parsed.get("hosts", []):
                if host.get("ip") in authorized:
                    raw.append({"ip": host["ip"], "source": "icmp", "hostname": host.get("hostname")})

    if "tcp" in selected:
        for ip in authorized[:MAX_TCP_HOSTS]:
            for port in TCP_SAFE_PORTS:
                result = _run_tool(db, "local_tcp_probe", {"target": ip, "port": port, "timeout_ms": 250}, actor, attempts)
                if result is not None and result.parsed.get("state") == "open":
                    raw.append({"ip": ip, "source": "tcp", "ports": [port]})

    merged = merge_observations(raw)
    guard = PolicyGuard()
    persisted: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    for ip, entry in merged.items():
        host, is_new = upsert_host(
            db,
            {
                "ip": ip,
                "mac": entry["mac"],
                "hostname": entry["hostname"],
                "vendor": entry["vendor"],
                "status": "up",
                "discovery_source": "multi-source",
            },
            guard=guard,
            actor=actor,
        )
        host.identification_status = entry["identification_status"]
        host.confidence = entry["confidence"]
        db.commit()
        for source in sorted(entry["sources"]):
            db.add(DeviceObservation(host_id=host.id, source=source, observed_at=now, data={"ports": sorted(entry["ports"])}, confidence=entry["confidence"], job_id=job_id))
            counter = db.query(DeviceDiscoverySource).filter(DeviceDiscoverySource.host_id == host.id, DeviceDiscoverySource.source == source).first()
            if counter is None:
                counter = DeviceDiscoverySource(host_id=host.id, source=source, first_observed_at=now, last_observed_at=now, observations_count=0)
                db.add(counter)
            counter.last_observed_at = now
            counter.observations_count = (counter.observations_count or 0) + 1
        db.commit()
        from backend.discovery.identification import identify_host
        from backend.discovery.links import link_same_mac

        duplicates = link_same_mac(db, host, entry["mac"])
        identification = identify_host(db, host.id, actor=actor)
        persisted.append(
            {
                "ip": ip,
                "sources": sorted(entry["sources"]),
                "confidence": entry["confidence"],
                "identification_status": identification["identification_status"],
                "device_type": identification["device_type"],
                "duplicates": duplicates.get("duplicates", 0),
                "new": is_new,
            }
        )

    return {
        "target": target,
        "authorized_ips": len(ips),
        "scanned_ips": len(authorized),
        "excluded_ips": len(ips) - len(authorized),
        "observations": len(raw),
        "devices": persisted,
        "tool_used": next((a["tool"] for a in attempts if a["status"] == "ok"), None),
        "attempts": attempts,
        "note": "Chaque observation conserve sa source et son horodatage ; aucun équipement n'est inventé.",
    }
