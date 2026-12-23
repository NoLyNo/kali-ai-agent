"""Continuous availability, latency and topology-change monitoring."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import PolicyDenied
from backend.core.events import event_bus
from backend.database.models import Host, MonitorSample, Service
from backend.network.ip_utils import assert_authorized_target
from backend.network.topology import upsert_host
from backend.security.policy import PolicyGuard
from backend.tools.registry import tool_registry

MANAGEMENT_PORTS = (22, 80, 443, 161)


class MonitoringEngine:
    def __init__(self, guard: PolicyGuard | None = None) -> None:
        self.guard = guard or PolicyGuard()

    def poll(self, db: Session, target: str | None = None, actor: str = "system") -> dict[str, Any]:
        """Poll authorized hosts (or a specific authorized target) with real measurements."""
        if self.guard.mode == "observation" or self.guard.settings.passive_only:
            raise PolicyDenied(
                "Active probing is disabled in observation/passive-only mode",
                {"mode": self.guard.mode, "passive_only": self.guard.settings.passive_only},
            )
        if target:
            ips = assert_authorized_target(target, db=db, guard=self.guard)
        else:
            ips = [h.ip for h in db.query(Host).all() if self.guard.is_authorized(h.ip, db=db)]
        samples: list[dict[str, Any]] = []
        for ip in ips:
            host, is_new = upsert_host(db, {"ip": ip, "status": "unknown", "discovery_source": "monitoring"}, guard=self.guard, actor=actor)
            previous = (
                db.query(MonitorSample)
                .filter(MonitorSample.host_id == host.id)
                .order_by(MonitorSample.created_at.desc())
                .first()
            )
            result = tool_registry.execute("local_icmp_latency", {"target": ip, "count": 1}, actor=actor, db=db)
            parsed = result.parsed if result.status == "ok" else {"reachable": False, "error": result.error, "method": "ping"}
            sample = MonitorSample(
                host_id=host.id,
                reachable=bool(parsed.get("reachable", False)),
                latency_ms=parsed.get("latency_ms"),
                packet_loss_pct=parsed.get("packet_loss_pct"),
                method=parsed.get("method", "ping"),
                details=parsed,
            )
            db.add(sample)
            host.status = "up" if sample.reachable else "down"
            host.last_seen = datetime.now(timezone.utc)
            db.commit()
            db.refresh(sample)

            open_ports = []
            if sample.reachable:
                for port in MANAGEMENT_PORTS:
                    probe = tool_registry.execute("local_tcp_probe", {"target": ip, "port": port, "timeout_ms": 200}, actor=actor, db=db)
                    if probe.status == "ok" and probe.parsed.get("state") == "open":
                        open_ports.append(port)
            previous_ports = {s.port for s in db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()}
            new_ports = sorted(set(open_ports) - previous_ports)

            changed = (
                (previous is not None and previous.reachable != sample.reachable)
                or bool(new_ports)
                or is_new
            )
            entry = {
                "host_id": host.id,
                "ip": ip,
                "reachable": sample.reachable,
                "latency_ms": sample.latency_ms,
                "packet_loss_pct": sample.packet_loss_pct,
                "method": sample.method,
                "new_ports": new_ports,
                "state_changed": changed,
                "recorded_at": sample.created_at.isoformat(),
            }
            samples.append(entry)
            if changed:
                event_bus.emit_sync("monitoring.change", entry, severity="warning" if not sample.reachable else "info")
        return {"targets": len(ips), "samples": samples}

    @staticmethod
    def snapshot(db: Session, limit_per_host: int = 30) -> list[dict[str, Any]]:
        hosts = db.query(Host).all()
        out = []
        for host in hosts:
            rows = (
                db.query(MonitorSample)
                .filter(MonitorSample.host_id == host.id)
                .order_by(MonitorSample.created_at.desc())
                .limit(limit_per_host)
                .all()
            )
            rows = list(reversed(rows))
            latencies = [r.latency_ms for r in rows if r.latency_ms is not None]
            out.append(
                {
                    "host_id": host.id,
                    "ip": host.ip,
                    "status": host.status,
                    "availability_pct": round(100 * sum(1 for r in rows if r.reachable) / len(rows), 1) if rows else None,
                    "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
                    "avg_packet_loss_pct": round(sum(r.packet_loss_pct or 0 for r in rows) / len(rows), 2) if rows else None,
                    "samples": [
                        {
                            "timestamp": r.created_at.isoformat() if r.created_at else None,
                            "reachable": r.reachable,
                            "latency_ms": r.latency_ms,
                            "packet_loss_pct": r.packet_loss_pct,
                        }
                        for r in rows
                    ],
                }
            )
        return out
