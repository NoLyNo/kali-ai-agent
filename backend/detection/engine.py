"""Deterministic threat/alerts correlation rules with controlled severity classes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from backend.core.events import event_bus
from backend.database.models import Alert, ConfigDiff, Finding, Host, MonitorSample, Service

SEVERITIES = ("info", "low", "medium", "high", "critical")


class DetectionRule:
    def __init__(self, rule_id: str, title: str, severity: str, category: str, fn: Callable[[Session], list[dict[str, Any]]]):
        self.rule_id = rule_id
        self.title = title
        self.severity = severity
        self.category = category
        self.fn = fn


def _rule_host_down(db: Session) -> list[dict[str, Any]]:
    out = []
    for host in db.query(Host).all():
        latest = (
            db.query(MonitorSample)
            .filter(MonitorSample.host_id == host.id)
            .order_by(MonitorSample.created_at.desc())
            .first()
        )
        if latest and not latest.reachable:
            out.append({"host_id": host.id, "description": f"{host.ip} is unreachable ({latest.method})", "evidence": {"sample_id": latest.id}})
    return out


def _rule_high_latency(db: Session) -> list[dict[str, Any]]:
    out = []
    for host in db.query(Host).all():
        latest = (
            db.query(MonitorSample)
            .filter(MonitorSample.host_id == host.id)
            .order_by(MonitorSample.created_at.desc())
            .first()
        )
        if latest and latest.latency_ms is not None and latest.latency_ms > 150:
            out.append({"host_id": host.id, "description": f"Latence élevée sur {host.ip}: {latest.latency_ms} ms", "evidence": {"latency_ms": latest.latency_ms}})
    return out


def _rule_packet_loss(db: Session) -> list[dict[str, Any]]:
    out = []
    for host in db.query(Host).all():
        latest = (
            db.query(MonitorSample)
            .filter(MonitorSample.host_id == host.id)
            .order_by(MonitorSample.created_at.desc())
            .first()
        )
        if latest and latest.packet_loss_pct is not None and latest.packet_loss_pct >= 10:
            out.append({"host_id": host.id, "description": f"Perte de paquets sur {host.ip}: {latest.packet_loss_pct}%", "evidence": {"packet_loss_pct": latest.packet_loss_pct}})
    return out


def _rule_kev(db: Session) -> list[dict[str, Any]]:
    out = []
    for f in db.query(Finding).filter(Finding.kev.is_(True)).all():
        if f.status in ("false_positive", "confirmed"):
            continue
        out.append({"host_id": f.host_id, "description": f"{f.cve_id or f.title} figure au CISA KEV (exploitation connue)", "evidence": {"finding_id": f.id, "status": f.status}})
    return out


def _rule_critical_cvss(db: Session) -> list[dict[str, Any]]:
    out = []
    for f in db.query(Finding).filter(Finding.severity == "critical").all():
        if f.status == "false_positive":
            continue
        out.append({"host_id": f.host_id, "description": f"Finding critique: {f.title} (CVSS {f.cvss_score})", "evidence": {"finding_id": f.id, "cvss": f.cvss_score}})
    return out


def _rule_config_anomaly(db: Session) -> list[dict[str, Any]]:
    out = []
    for diff in db.query(ConfigDiff).all():
        for anomaly in diff.anomalies or []:
            out.append(
                {
                    "host_id": diff.backup.host_id,
                    "description": f"Changement de configuration inhabituel: {anomaly['type']}",
                    "evidence": {"diff_id": diff.id, "anomaly": anomaly},
                }
            )
    return out


def _rule_new_host(db: Session) -> list[dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
    out = []
    for host in db.query(Host).all():
        first = host.first_seen
        if first is None:
            continue
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        if first >= cutoff:
            out.append({"host_id": host.id, "description": f"Nouvel équipement détecté: {host.ip}", "evidence": {"first_seen": first.isoformat()}})
    return out


def _rule_new_service(db: Session) -> list[dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
    out = []
    ips = {h.id: h.ip for h in db.query(Host).all()}
    for svc in db.query(Service).all():
        created = svc.created_at
        if created is None:
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created >= cutoff:
            out.append(
                {
                    "host_id": svc.host_id,
                    "description": f"Nouveau service détecté: {ips.get(svc.host_id, svc.host_id)} port {svc.port}/{svc.protocol}",
                    "evidence": {"service_id": svc.id, "port": svc.port, "protocol": svc.protocol},
                }
            )
    return out


RULES = [
    DetectionRule("D001_HOST_DOWN", "Équipement injoignable", "critical", "availability", _rule_host_down),
    DetectionRule("D002_HIGH_LATENCY", "Latence anormale", "medium", "performance", _rule_high_latency),
    DetectionRule("D003_PACKET_LOSS", "Perte de paquets", "medium", "availability", _rule_packet_loss),
    DetectionRule("D004_CISA_KEV", "CVE activement exploitée", "critical", "vulnerability", _rule_kev),
    DetectionRule("D005_CRITICAL_CVSS", "Vulnérabilité critique", "high", "vulnerability", _rule_critical_cvss),
    DetectionRule("D006_CONFIG_ANOMALY", "Anomalie de configuration", "high", "configuration", _rule_config_anomaly),
    DetectionRule("D007_NEW_HOST", "Nouvel équipement", "info", "topology", _rule_new_host),
    DetectionRule("D008_NEW_SERVICE", "Nouveau service exposé", "medium", "topology", _rule_new_service),
]


class DetectionEngine:
    def evaluate(self, db: Session) -> dict[str, Any]:
        created = 0
        for rule in RULES:
            for item in rule.fn(db):
                title = f"[{rule.rule_id}] {rule.title}"
                existing = (
                    db.query(Alert)
                    .filter(
                        Alert.rule_id == rule.rule_id,
                        Alert.host_id == item.get("host_id"),
                        Alert.description == item["description"],
                        Alert.status == "open",
                    )
                    .first()
                )
                if existing:
                    continue
                alert = Alert(
                    host_id=item.get("host_id"),
                    rule_id=rule.rule_id,
                    title=title,
                    description=item["description"],
                    severity=rule.severity,
                    category=rule.category,
                    evidence=item.get("evidence", {}),
                )
                db.add(alert)
                created += 1
                event_bus.emit_sync(
                    "alert.created",
                    {"alert_id": alert.id, "severity": alert.severity, "title": title},
                    severity=alert.severity,
                )
        db.commit()
        return {"rules_evaluated": len(RULES), "alerts_created": created, "open_alerts": db.query(Alert).filter(Alert.status == "open").count()}


detection_engine = DetectionEngine()
