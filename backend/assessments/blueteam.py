"""Phase 3 - Blue Team: baseline, capture-based detection, hardening, drift explanation."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy.orm import Session

from backend.core.errors import AppError, ValidationError
from backend.database.models import Alert, Baseline, Host, Service
from backend.security.audit import record_audit
from backend.tools.registry import tool_registry

# Fixed allowlist of capture intents mapped to real display filters - never free text.
CAPTURE_FILTERS: dict[str, str] = {
    "arp": "arp",
    "telnet": "telnet",
    "ftp": "ftp",
    "http": "http",
    "syn_scan": "tcp.flags.syn==1 && tcp.flags.ack==0",
}


def _interfaces() -> list[str]:
    return sorted(psutil.net_if_addrs().keys())


def compute_baseline(db: Session, label: str = "default", actor: str = "system") -> dict[str, Any]:
    """Snapshot the inventory and alert on any new host or port versus the previous baseline."""
    hosts = db.query(Host).all()
    services = db.query(Service).all()
    ip_by_host = {h.id: h.ip for h in hosts}
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hosts": sorted(h.ip for h in hosts),
        "services": sorted(f"{ip_by_host.get(s.host_id, '?')}:{s.port}/{s.protocol}" for s in services),
    }
    previous = db.query(Baseline).order_by(Baseline.created_at.desc()).first()
    diff: dict[str, Any] | None = None
    if previous and previous.data:
        prev = previous.data
        new_hosts = sorted(set(data["hosts"]) - set(prev.get("hosts", [])))
        new_services = sorted(set(data["services"]) - set(prev.get("services", [])))
        removed_hosts = sorted(set(prev.get("hosts", [])) - set(data["hosts"]))
        diff = {"new_hosts": new_hosts, "new_services": new_services, "removed_hosts": removed_hosts, "previous_id": previous.id}
        host_by_ip = {h.ip: h.id for h in hosts}
        for ip in new_hosts:
            db.add(Alert(host_id=host_by_ip.get(ip), rule_id="B001_BASELINE_NEW_HOST", title="[B001] Nouvel hôte vs baseline", description=f"{ip} n'existait pas dans la baseline précédente.", severity="high", category="baseline", evidence={"baseline_id": previous.id}))
        for item in new_services:
            ip = item.split(":")[0]
            db.add(Alert(host_id=host_by_ip.get(ip), rule_id="B002_BASELINE_NEW_PORT", title="[B002] Nouveau port vs baseline", description=f"{item} n'existait pas dans la baseline précédente.", severity="medium", category="baseline", evidence={"baseline_id": previous.id, "service": item}))
        db.commit()
    baseline = Baseline(label=label, data=data, created_by=actor)
    db.add(baseline)
    db.commit()
    db.refresh(baseline)
    record_audit(db, actor, "blueteam.baseline", baseline.id, details={"hosts": len(data["hosts"]), "services": len(data["services"]), "new_hosts": len(diff["new_hosts"]) if diff else 0, "new_services": len(diff["new_services"]) if diff else 0})
    return {
        "baseline_id": baseline.id,
        "current": {"hosts": len(data["hosts"]), "services": len(data["services"])},
        "diff": diff,
        "alerts_created": (len(diff["new_hosts"]) + len(diff["new_services"])) if diff else 0,
        "note": "Première baseline : aucun différentiel possible." if diff is None else None,
    }


def analyze_capture(text: str, intent: str) -> list[dict[str, Any]]:
    """Heuristic, documented analysis of real capture output (never fabricated)."""
    anomalies: list[dict[str, Any]] = []
    lines = [line for line in (text or "").splitlines() if line.strip()]
    if intent == "arp":
        claims: dict[str, set[str]] = {}
        for line in lines:
            ip_match = re.search(r'"arp\.src\.proto_ipv4"\s*:\s*"([\d.]+)"', line)
            mac_match = re.search(r'"arp\.src\.hw_mac"\s*:\s*"([0-9a-f:]{17})"', line)
            opcode = re.search(r'"arp\.opcode"\s*:\s*"?(\d+)"?', line)
            if ip_match and mac_match and opcode and opcode.group(1) == "2":
                claims.setdefault(ip_match.group(1), set()).add(mac_match.group(1).lower())
        for ip, macs in claims.items():
            if len(macs) > 1:
                anomalies.append({"type": "arp_spoofing_suspect", "severity": "high", "detail": f"L'IP {ip} est revendiquée par plusieurs MAC : {', '.join(sorted(macs))}", "evidence": {"ip": ip, "macs": sorted(macs)}})
    elif intent in {"telnet", "ftp", "http"}:
        if lines:
            anomalies.append({"type": "cleartext_protocol", "severity": "high" if intent in {"telnet", "ftp"} else "medium", "detail": f"Trafic {intent.upper()} en clair observé : {len(lines)} paquet(s)", "evidence": {"protocol": intent, "packets": len(lines)}})
    elif intent == "syn_scan":
        ports_by_src: dict[str, set[str]] = {}
        for line in lines:
            src = re.search(r'"ip\.src"\s*:\s*"([\d.]+)"', line)
            dst_port = re.search(r'"tcp\.dstport"\s*:\s*"?(\d+)"?', line)
            if src and dst_port:
                ports_by_src.setdefault(src.group(1), set()).add(dst_port.group(1))
        for src, ports in ports_by_src.items():
            if len(ports) >= 10:
                anomalies.append({"type": "port_scan_suspect", "severity": "medium", "detail": f"{src} a tenté {len(ports)} ports distincts (SYN sans ACK)", "evidence": {"source": src, "distinct_ports": len(ports)}})
    return anomalies


def run_capture(
    db: Session,
    interface: str,
    capture_filter: str = "arp",
    count: int = 30,
    duration: int = 10,
    actor: str = "system",
) -> dict[str, Any]:
    if interface not in _interfaces():
        raise ValidationError("Unknown local interface", {"interface": interface, "available": _interfaces()})
    if capture_filter not in CAPTURE_FILTERS:
        raise ValidationError("Capture intent must be one of the fixed allowlist", {"capture_filter": capture_filter, "available": sorted(CAPTURE_FILTERS)})
    filter_expr = CAPTURE_FILTERS[capture_filter]
    res = tool_registry.execute(
        "tshark",
        {"interface": interface, "count": count, "duration": duration, "bpf_filter": filter_expr},
        actor=actor,
        db=db,
    )
    if res.status != "ok":
        return {"status": res.status, "error": res.error, "interface": interface, "capture_filter": capture_filter, "filter": filter_expr, "anomalies": []}
    anomalies = analyze_capture(res.stdout, capture_filter)
    record_audit(db, actor, "blueteam.capture", details={"interface": interface, "filter": capture_filter, "anomalies": len(anomalies)})
    return {
        "status": "ok",
        "interface": interface,
        "capture_filter": capture_filter,
        "filter": filter_expr,
        "packets": len([line for line in (res.stdout or "").splitlines() if line.strip()]),
        "anomalies": anomalies,
        "summary": "Aucune anomalie détectée sur la capture." if not anomalies else f"{len(anomalies)} anomalie(s) détectée(s).",
    }


def run_lynis(db: Session, actor: str = "system") -> dict[str, Any]:
    res = tool_registry.execute("lynis", {}, actor=actor, db=db)
    if res.status != "ok":
        return {"status": res.status, "error": res.error, "hardening_index": None, "warnings": []}
    parsed = res.parsed if isinstance(res.parsed, dict) else {}
    record_audit(db, actor, "blueteam.lynis", details={"hardening_index": parsed.get("hardening_index")})
    return {
        "status": "ok",
        "hardening_index": parsed.get("hardening_index"),
        "warnings": parsed.get("warnings", [])[:20] if isinstance(parsed.get("warnings"), list) else [],
        "suggestions": parsed.get("suggestions", [])[:20] if isinstance(parsed.get("suggestions"), list) else [],
        "summary": parsed.get("summary", ""),
    }
