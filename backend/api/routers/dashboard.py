"""Operations dashboard: real SOC aggregates computed from persisted data.

Nothing here is invented: every number is derived from the local database
(findings, alerts, hosts, services, monitor samples, backups, tool detection).
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import (
    Alert,
    ConfigBackup,
    Finding,
    Host,
    MonitorSample,
    Recommendation,
    Report,
    Service,
    Task,
    ToolInvocation,
    TopologyEdge,
    User,
)
from backend.security.rbac import require_permission

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

HEALTH_FORMULA = (
    "100 − pénalités plafonnées : 10/finding critique (max 40), 4/élevé (max 20), 1/moyen (max 10), "
    "5/alerte critique ouverte (max 10), 2/alerte élevée (max 5), 5/hôte injoignable (max 10), 5/sauvegarde en échec (max 5)."
)


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def compute_health(findings: list[Finding], alerts: list[Alert], hosts_down: int, backups_failed: int) -> dict[str, Any]:
    """Deterministic incident health score (0-100), fully documented."""
    active = [f for f in findings if f.status != "false_positive"]
    critical_findings = sum(1 for f in active if f.severity == "critical")
    high_findings = sum(1 for f in active if f.severity == "high")
    medium_findings = sum(1 for f in active if f.severity == "medium")
    critical_alerts = sum(1 for a in alerts if a.severity == "critical")
    high_alerts = sum(1 for a in alerts if a.severity == "high")

    penalty = (
        min(40, 10 * critical_findings)
        + min(20, 4 * high_findings)
        + min(10, 1 * medium_findings)
        + min(10, 5 * critical_alerts)
        + min(5, 2 * high_alerts)
        + min(10, 5 * hosts_down)
        + min(5, 5 * backups_failed)
    )
    score = max(0, 100 - penalty)
    if score >= 85:
        level, color = "Excellent", "#16a34a"
    elif score >= 70:
        level, color = "Bon", "#0ea5e9"
    elif score >= 50:
        level, color = "Moyen", "#d97706"
    elif score >= 30:
        level, color = "Dégradé", "#ea580c"
    else:
        level, color = "Critique", "#dc2626"
    return {
        "score": score,
        "level": level,
        "color": color,
        "formula": HEALTH_FORMULA,
        "status": "Opérationnel" if score >= 70 else "Dégradé" if score >= 40 else "Critique",
        "active_cases": len(active) + len(alerts),
        "critical_cases": critical_findings + critical_alerts,
    }


def _build_ai_summary(
    health: dict[str, Any],
    active_findings: list[Finding],
    open_alerts: list[Alert],
    hosts: list[Host],
    availability: float | None,
    backups_ok: int,
    backups_total: int,
    tools_available: int,
    tools_total: int,
) -> dict[str, Any]:
    kev = [f for f in active_findings if f.kev]
    critical = [f for f in active_findings if f.severity == "critical"]
    sentences: list[str] = []
    if critical or kev:
        target = critical[0] if critical else kev[0]
        sentences.append(
            f"{len(critical)} finding(s) critique(s) et {len(kev)} vulnérabilité(s) au catalogue CISA KEV "
            f"nécessitent une priorisation immédiate (ex. « {target.title[:90]} » sur {next((h.ip for h in hosts if h.id == target.host_id), 'hôte inconnu')})."
        )
    elif active_findings:
        sentences.append(f"{len(active_findings)} finding(s) actif(s), aucun critique : maintenir la revue planifiée et confirmer les statuts potentiels par un outil dédié.")
    else:
        sentences.append("Aucun finding actif enregistré : importer ou synchroniser les bases CVE puis lancer une corrélation pour évaluer l'exposition réelle.")
    if open_alerts:
        by_sev = Counter(a.severity for a in open_alerts)
        sentences.append(f"{len(open_alerts)} alerte(s) ouverte(s) ({', '.join(f'{k}={v}' for k, v in sorted(by_sev.items()))}) issues des règles de détection déterministes.")
    else:
        sentences.append("Aucune alerte ouverte : les règles de détection n'ont rien signalé sur les dernières mesures.")
    if availability is not None:
        sentences.append(f"Disponibilité mesurée des équipements : {availability}% sur les échantillons réels de supervision.")
    sentences.append(f"Sauvegardes intègres : {backups_ok}/{backups_total}. Outils externes disponibles : {tools_available}/{tools_total} sur cet hôte.")
    return {
        "text": " ".join(sentences),
        "provider": "local_rules (déterministe, sans LLM externe)",
        "sources": [
            "base locale : findings, alertes, hôtes, mesures, sauvegardes",
            "détection réelle des outils au démarrage",
            f"indice de santé {health['score']}/100 ({health['level']})",
        ],
        "kev": len(kev),
        "critical": len(critical),
    }


@router.get("/dashboard/operations")
def operations(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    hosts = db.query(Host).all()
    findings = db.query(Finding).all()
    active_findings = [f for f in findings if f.status != "false_positive"]
    open_alerts = db.query(Alert).filter(Alert.status == "open").all()
    backups = db.query(ConfigBackup).all()
    backups_ok = sum(1 for b in backups if b.status == "ok")
    backups_failed = sum(1 for b in backups if b.status != "ok")
    hosts_down = sum(1 for h in hosts if h.status == "down")
    samples = db.query(MonitorSample).all()
    availability = round(100 * sum(1 for s in samples if s.reachable) / len(samples), 1) if samples else None

    from backend.tools.registry import tool_registry

    tools = tool_registry.status()
    tools_available = sum(1 for t in tools if t["available"])

    health = compute_health(findings, open_alerts, hosts_down, backups_failed)

    host_ips = {h.id: h.ip for h in hosts}
    critical_hosts = {f.host_id for f in active_findings if f.severity == "critical"}

    # 7-day real trend from creation timestamps
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
    trend = {d: {"date": d, "alertes": 0, "findings": 0, "sauvegardes": 0} for d in days}
    for row in db.query(Alert).all():
        key = _utc(row.created_at).date().isoformat()
        if key in trend:
            trend[key]["alertes"] += 1
    for row in findings:
        key = _utc(row.created_at).date().isoformat()
        if key in trend:
            trend[key]["findings"] += 1
    for row in backups:
        key = _utc(row.created_at).date().isoformat()
        if key in trend:
            trend[key]["sauvegardes"] += 1

    source_counts = Counter((f.source or "inconnu") for f in active_findings)
    total_sources = sum(source_counts.values())
    attribution = [
        {"source": source, "count": count, "pct": round(100 * count / total_sources, 1) if total_sources else 0}
        for source, count in source_counts.most_common(5)
    ]

    recent_alerts = sorted(open_alerts, key=lambda a: _utc(a.created_at), reverse=True)[:6]
    summary = _build_ai_summary(health, active_findings, open_alerts, hosts, availability, backups_ok, len(backups), tools_available, len(tools))

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "health": health,
        "kpis": {
            "active_findings": len(active_findings),
            "critical_findings": sum(1 for f in active_findings if f.severity == "critical"),
            "open_alerts": len(open_alerts),
            "hosts_up": sum(1 for h in hosts if h.status == "up"),
            "hosts_total": len(hosts),
            "services_open": db.query(Service).filter(Service.state == "open").count(),
            "backups_ok": backups_ok,
            "backups_total": len(backups),
            "kev_findings": sum(1 for f in active_findings if f.kev),
            "availability_pct": availability,
            "tools_available": tools_available,
            "tools_total": len(tools),
        },
        "ai_summary": summary,
        "attribution": attribution,
        "severity": {sev: sum(1 for f in active_findings if f.severity == sev) for sev in ("critical", "high", "medium", "low", "info")},
        "statuses": {st: sum(1 for f in findings if f.status == st) for st in ("potential", "confirmed", "unverified", "false_positive", "accepted_risk", "remediated")},
        "trend": list(trend.values()),
        "recent_alerts": [
            {
                "id": a.id,
                "incident": f"INC-{a.id[:6].upper()}",
                "rule_id": a.rule_id,
                "title": a.title,
                "description": a.description,
                "severity": a.severity,
                "category": a.category,
                "status": a.status,
                "ip": host_ips.get(a.host_id) if a.host_id else None,
                "created_at": _utc(a.created_at).isoformat(),
            }
            for a in recent_alerts
        ],
        "top_findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "cvss_score": f.cvss_score,
                "kev": f.kev,
                "ip": host_ips.get(f.host_id),
            }
            for f in sorted(active_findings, key=lambda f: (f.cvss_score or 0), reverse=True)[:5]
        ],
        "topology": {
            "nodes": [
                {"id": h.id, "ip": h.ip, "status": h.status, "vendor": h.vendor, "device_type": h.device_type, "critical": h.id in critical_hosts}
                for h in hosts
            ],
            "edges": [
                {"source": e.source_host_id, "target": e.target_host_id, "relation": e.relation, "critical": e.source_host_id in critical_hosts or e.target_host_id in critical_hosts}
                for e in db.query(TopologyEdge).all()
            ],
        },
        "counts": {
            "recommendations": db.query(Recommendation).count(),
            "reports": db.query(Report).count(),
            "tasks": db.query(Task).count(),
            "tool_invocations": db.query(ToolInvocation).count(),
        },
    }


@router.get("/dashboard/overview")
def overview(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    findings = db.query(Finding).all()
    return {
        "hosts": db.query(Host).count(),
        "hosts_up": db.query(Host).filter(Host.status == "up").count(),
        "services_open": db.query(Service).filter(Service.state == "open").count(),
        "findings": len(findings),
        "findings_by_severity": {
            sev: sum(1 for f in findings if f.severity == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
        "findings_by_status": {
            st: sum(1 for f in findings if f.status == st)
            for st in ("potential", "confirmed", "unverified", "false_positive", "accepted_risk", "remediated")
        },
        "kev_findings": sum(1 for f in findings if f.kev and f.status != "false_positive"),
        "open_alerts": db.query(Alert).filter(Alert.status == "open").count(),
        "monitor_samples": db.query(MonitorSample).count(),
        "backups_ok": db.query(ConfigBackup).filter(ConfigBackup.status == "ok").count(),
        "recommendations": db.query(Recommendation).count(),
        "reports": db.query(Report).count(),
        "tasks": db.query(Task).count(),
        "tool_invocations": db.query(ToolInvocation).count(),
    }
