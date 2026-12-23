"""Network Scanner Engine: authorized port/service enumeration."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import PolicyDenied
from backend.core.events import event_bus
from backend.core.logging import get_logger
from backend.database.models import ScanResult, Service
from backend.network.ip_utils import assert_authorized_target
from backend.network.topology import upsert_host, upsert_service
from backend.security.policy import PolicyGuard
from backend.security.validation import validate_port_list
from backend.tools.registry import tool_registry

log = get_logger("scanner")
DEFAULT_PORTS = "22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,8080,8443"


def _parse_port_spec(spec: str) -> list[int]:
    validate_port_list(spec)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-"))
            ports.update(range(a, min(b, a + 63) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)[:64]


class ScannerEngine:
    def __init__(self, guard: PolicyGuard | None = None) -> None:
        self.guard = guard or PolicyGuard()

    def scan(
        self,
        db: Session,
        target: str,
        ports: str = DEFAULT_PORTS,
        tool: str = "auto",
        version_detection: bool = False,
        actor: str = "system",
    ) -> dict[str, Any]:
        if self.guard.mode == "observation" or self.guard.settings.passive_only:
            raise PolicyDenied(
                "Active port scanning is disabled in observation/passive-only mode",
                {"mode": self.guard.mode, "passive_only": self.guard.settings.passive_only},
            )
        ips = assert_authorized_target(target, db=db, guard=self.guard)
        validate_port_list(ports)
        if len(ips) > 64:
            raise ValueError("Maximum 64 hosts per scan task")

        nmap_info = next((t for t in tool_registry.status() if t["name"] == "nmap"), None)
        use_nmap = tool in {"nmap", "auto"} and bool(nmap_info and nmap_info["available"])

        if use_nmap:
            return self._scan_with_nmap(db, target, ips, ports, actor, version_detection)
        return self._scan_with_tcp_probe(db, ips, ports, actor)

    def _scan_with_nmap(
        self,
        db: Session,
        target: str,
        ips: list[str],
        ports: str,
        actor: str,
        version_detection: bool = False,
    ) -> dict[str, Any]:
        # -sT (connect scan) is fast and works unprivileged; -sV probes versions but
        # can take minutes on unknown/dummy services, so it is strictly opt-in.
        scan_type = "-sV" if version_detection else "-sT"
        result = tool_registry.execute("nmap", {"target": target, "ports": ports, "scan_type": scan_type}, actor=actor, db=db)
        if result.status != "ok":
            return {"status": result.status, "error": result.error, "tool": "nmap", "hosts": []}
        db.add(ScanResult(tool="nmap", target=target, status="ok", raw_summary="", parsed=result.parsed, command_display=result.command_display))
        db.commit()
        services_seen = 0
        for host_data in result.parsed.get("hosts", []):
            if host_data.get("ip") not in ips:
                continue
            host, _ = upsert_host(db, host_data, guard=self.guard, actor=actor)
            for svc in host_data.get("services", []):
                upsert_service(db, host, svc)
                services_seen += 1
        payload = {"status": "ok", "tool": "nmap", "hosts_scanned": len(ips), "services_found": services_seen}
        event_bus.emit_sync("scan.completed", payload)
        return payload

    def _scan_with_tcp_probe(self, db: Session, ips: list[str], ports: str, actor: str) -> dict[str, Any]:
        port_list = _parse_port_spec(ports)
        checks = 0
        open_services: list[dict[str, Any]] = []
        for ip in ips:
            host, _ = upsert_host(db, {"ip": ip, "status": "up", "discovery_source": "local_tcp_probe"}, guard=self.guard, actor=actor)
            for port in port_list:
                checks += 1
                result = tool_registry.execute(
                    "local_tcp_probe",
                    {"target": ip, "port": port, "timeout_ms": 250, "banner": True},
                    actor=actor,
                    db=db,
                )
                if result.status != "ok" or result.parsed.get("state") != "open":
                    continue
                banner = result.parsed.get("banner")
                svc = upsert_service(
                    db,
                    host,
                    {
                        "port": port,
                        "protocol": "tcp",
                        "state": "open",
                        "name": self._guess_service_name(port),
                        "banner": banner,
                        "evidence": result.parsed,
                    },
                )
                open_services.append({"ip": ip, "port": svc.port, "name": svc.name, "banner": banner})
        payload = {
            "status": "ok",
            "tool": "local_tcp_probe",
            "hosts_scanned": len(ips),
            "checks": checks,
            "services_found": len(open_services),
            "services": open_services,
        }
        event_bus.emit_sync("scan.completed", payload)
        log.info("scan_completed", extra={"event": "scan", "checks": checks, "open": len(open_services)})
        return payload

    @staticmethod
    def _guess_service_name(port: int) -> str | None:
        known = {22: "ssh", 23: "telnet", 53: "domain", 80: "http", 443: "https", 445: "microsoft-ds", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 8080: "http-proxy", 8443: "https-alt"}
        return known.get(port)
