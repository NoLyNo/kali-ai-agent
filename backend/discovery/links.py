"""Evidence-based topology links and duplicate detection.

A link is only created from a real observation (same L2 MAC seen on two IPs) -
never from similar IP addresses.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Host, TopologyEdge


def link_same_mac(db: Session, host: Host, mac: str | None) -> dict[str, Any]:
    """Detect another host with the same MAC and record an evidence-based edge."""
    if not mac:
        return {"status": "no_mac", "duplicates": 0}
    others = db.query(Host).filter(Host.mac == mac, Host.id != host.id).all()
    if not others:
        return {"status": "unique", "duplicates": 0, "mac": mac}

    created = 0
    for other in others:
        existing = (
            db.query(TopologyEdge)
            .filter(
                ((TopologyEdge.source_host_id == host.id) & (TopologyEdge.target_host_id == other.id))
                | ((TopologyEdge.source_host_id == other.id) & (TopologyEdge.target_host_id == host.id))
            )
            .first()
        )
        if existing is None:
            db.add(
                TopologyEdge(
                    source_host_id=host.id,
                    target_host_id=other.id,
                    relation="same_l2_mac",
                    evidence={"mac": mac, "ips": [host.ip, other.ip], "basis": "même adresse MAC observée sur deux IP", "confidence": 0.8},
                )
            )
            created += 1
        host.extra_metadata = {**((host.extra_metadata or {})), "duplicate_mac_of": other.ip}
    db.commit()
    return {"status": "duplicate_mac", "duplicates": len(others), "edges_created": created, "mac": mac, "others": [o.ip for o in others]}
