"""Security Posture Management: documented, separate indicators with coverage limits.

Honesty rules:
- an indicator with no data is `None` with a reason - never 0;
- every score lists what was evaluated, what was not, and the collection date;
- absence of data is never interpreted as absence of risk.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Alert, CVE, ConfigBackup, Finding, Host, MonitorSample, SecurityPostureSnapshot, Service, User

WEIGHTS: dict[str, float] = {
    "vulnerability": 0.25,
    "configuration": 0.20,
    "exposure": 0.20,
    "patch": 0.15,
    "access": 0.10,
    "monitoring": 0.10,
}

SEVERITY_PENALTY = {"critical": 20, "high": 8, "medium": 2, "low": 0.5, "info": 0}


def _indicator(score: float | None, reason: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"score": None if score is None else round(max(0.0, min(100.0, score)), 1), "reason": reason, "details": details or {}}


def _vulnerability(db: Session) -> dict[str, Any]:
    cves = db.query(CVE).count()
    hosts = db.query(Host).count()
    if cves == 0:
        return _indicator(None, "aucune base CVE synchronisée : impossible d'évaluer les vulnérabilités", {"cves": 0})
    if hosts == 0:
        return _indicator(None, "aucun équipement inventorié : aucune conclusion possible", {"hosts": 0})
    findings = db.query(Finding).filter(Finding.status != "false_positive").all()
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings) + 5 * sum(1 for f in findings if f.kev)
    kev = sum(1 for f in findings if f.kev)
    return _indicator(
        100 - min(100, penalty),
        f"{len(findings)} finding(s) actif(s) dont {kev} KEV",
        {"findings": len(findings), "kev": kev, "cves": cves, "hosts": hosts},
    )


def _configuration(db: Session) -> dict[str, Any]:
    backups = db.query(ConfigBackup).filter(ConfigBackup.status == "ok").count()
    if backups == 0:
        return _indicator(None, "aucune configuration sauvegardée ni auditée", {"backups": 0})
    weak = db.query(Finding).filter(Finding.source == "config_audit", Finding.status != "false_positive").count()
    return _indicator(100 - 5 * weak, f"{weak} faiblesse(s) de configuration sur {backups} sauvegarde(s)", {"weak_settings": weak, "backups": backups})


def _exposure(db: Session) -> dict[str, Any]:
    services = db.query(Service).filter(Service.state == "open").all()
    if not services:
        return _indicator(None, "aucun service ouvert observé (aucun scan exécuté ?)", {"services": 0})
    from backend.agents.firewall_security_agent import PORT_SEVERITY

    weights = {"critical": 15, "high": 8, "medium": 3, "low": 1}
    penalty = sum(weights.get(PORT_SEVERITY.get(s.port, "low"), 1) for s in services)
    critical = sum(1 for s in services if PORT_SEVERITY.get(s.port) == "critical")
    return _indicator(100 - penalty, f"{len(services)} service(s) exposé(s) dont {critical} critique(s)", {"services": len(services), "critical_ports": critical})


def _patch(db: Session) -> dict[str, Any]:
    return _indicator(None, "gestion des correctifs non implémentée (Patch Management à venir)", {})


def _access(db: Session) -> dict[str, Any]:
    from backend.assessments.platform_audit import run_platform_audit

    audit = run_platform_audit(db)
    relevant = [c for c in audit["checks"] if c["id"] in {"JWT_SECRET", "ADMIN", "RBAC", "SESSIONS", "ENV_FILE"}]
    if not relevant:
        return _indicator(None, "aucun contrôle d'accès évaluable", {})
    value = {"pass": 100, "warn": 50, "fail": 0}
    base = sum(value[c["status"]] for c in relevant) / len(relevant)
    admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).all()
    mfa = sum(1 for u in admins if u.mfa_enabled)
    if admins:
        base = 0.7 * base + 0.3 * (100 * mfa / len(admins))
    return _indicator(
        base,
        f"{len(relevant)} contrôles d'accès, MFA {mfa}/{len(admins)} admin(s)",
        {"controls": {c["id"]: c["status"] for c in relevant}, "mfa_admins": mfa, "admins": len(admins)},
    )


def _monitoring(db: Session) -> dict[str, Any]:
    from backend.vulnerabilities.sources.base import source_status

    status = source_status(db)
    fresh = [s for s in status["sources"] if not s["stale"] and s["last_status"] == "ok"]
    samples = db.query(MonitorSample).count()
    alerts = db.query(Alert).count()
    parts = [
        {"name": "sources CVE à jour", "value": 100 if fresh else 0, "detail": f"{len(fresh)}/{len(status['sources'])} source(s)"},
        {"name": "mesures de supervision", "value": 100 if samples else 0, "detail": f"{samples} mesure(s)"},
        {"name": "alertes produites", "value": 100 if alerts else 0, "detail": f"{alerts} alerte(s)"},
    ]
    return _indicator(sum(p["value"] for p in parts) / len(parts), "couverture de supervision (métrique de couverture, pas de risque)", {"parts": parts})


def evaluate_posture(db: Session, actor: str = "system") -> dict[str, Any]:
    subs = {
        "vulnerability": _vulnerability(db),
        "configuration": _configuration(db),
        "exposure": _exposure(db),
        "patch": _patch(db),
        "access": _access(db),
        "monitoring": _monitoring(db),
    }
    evaluated = {k: v for k, v in subs.items() if v["score"] is not None}
    not_evaluated = {k: v["reason"] for k, v in subs.items() if v["score"] is None}

    if evaluated:
        weight_sum = sum(WEIGHTS[k] for k in evaluated)
        global_score = round(sum(v["score"] * WEIGHTS[k] for k, v in evaluated.items()) / weight_sum, 1)
    else:
        global_score = None

    weak_points = [
        f"{key} ({value['score']}/100) : {value['reason']}"
        for key, value in sorted(evaluated.items(), key=lambda kv: kv[1]["score"])
        if value["score"] is not None and value["score"] < 70
    ][:4]
    priorities = [key for key, _ in sorted(evaluated.items(), key=lambda kv: kv[1]["score"])][:3]

    snapshot = SecurityPostureSnapshot(
        global_score=global_score,
        sub_scores={k: v["score"] for k, v in subs.items()},
        coverage={
            "evaluated": sorted(evaluated),
            "not_evaluated": not_evaluated,
            "weights": WEIGHTS,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "note": "Un indicateur sans données vaut null, jamais 0.",
        },
        weak_points=weak_points,
        priorities=priorities,
        evaluated_by=actor,
    )
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)
    return {
        "snapshot_id": snapshot.id,
        "created_at": snapshot.created_at.isoformat(),
        "global_score": global_score,
        "sub_scores": subs,
        "coverage": snapshot.coverage,
        "weak_points": weak_points,
        "priorities": priorities,
        "note": "Un indicateur sans données vaut null, jamais 0 ; la couverture liste ce qui n'a pas été évalué.",
    }
