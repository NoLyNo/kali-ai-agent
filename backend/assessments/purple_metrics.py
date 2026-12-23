"""Phase 8 - Purple Team metrics computed from real records.

Detection Coverage, Detection Gap, Alert Accuracy, False Positive Rate,
Mean Time To Detect (MTTD) and Mean Time To Respond (MTTR). Every metric is
derived from persisted data and comes with its exact definition - no estimate
is presented as a measurement.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Alert, AttackPath, Finding, SecurityIncident
from backend.knowledge.mitre import lookup


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return _utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def detection_coverage(db: Session) -> dict[str, Any]:
    paths = db.query(AttackPath).all()
    by_technique: dict[str, dict[str, Any]] = {}
    for path in paths:
        from backend.knowledge.mitre import extract_id

        technique_id = extract_id(path.technique) or "NON MAPPÉ"
        info = lookup(path.technique)
        entry = by_technique.setdefault(
            technique_id,
            {
                "technique": technique_id,
                "name": info["name"] if info else technique_id,
                "tactic": info["tactic"] if info else "Inconnue",
                "total": 0,
                "detected": 0,
                "missed": 0,
                "not_tested": 0,
            },
        )
        entry["total"] += 1
        result = path.purple_result if path.purple_result in {"detected", "missed", "not_tested"} else "not_tested"
        entry[result] += 1
    techniques = []
    for entry in by_technique.values():
        tested = entry["detected"] + entry["missed"]
        entry["coverage_pct"] = round(100 * entry["detected"] / tested, 1) if tested else None
        techniques.append(entry)
    techniques.sort(key=lambda t: (t["coverage_pct"] is None, t["coverage_pct"] if t["coverage_pct"] is not None else 101))
    tested_total = sum(t["detected"] + t["missed"] for t in techniques)
    detected_total = sum(t["detected"] for t in techniques)
    return {
        "coverage_pct": round(100 * detected_total / tested_total, 1) if tested_total else None,
        "paths_total": len(paths),
        "tested_total": tested_total,
        "detected_total": detected_total,
        "gaps": [t["technique"] for t in techniques if t["missed"] > 0],
        "techniques": techniques,
        "definition": "Couverture = chemins détectés / (détectés + manqués), par technique MITRE puis globalement.",
    }


def timing_metrics(db: Session) -> dict[str, Any]:
    mttd_values: list[float] = []
    for path in db.query(AttackPath).filter(AttackPath.purple_result == "detected").all():
        created = _utc(path.created_at)
        if created is None or path.host_id is None:
            continue
        first_alert = (
            db.query(Alert)
            .filter(Alert.host_id == path.host_id, Alert.created_at >= created)
            .order_by(Alert.created_at.asc())
            .first()
        )
        if first_alert is not None:
            delta = (_utc(first_alert.created_at) - created).total_seconds()
            if delta >= 0:
                mttd_values.append(delta)

    mttr_values: list[float] = []
    for incident in db.query(SecurityIncident).all():
        created = _utc(incident.created_at)
        resolved_at = None
        for entry in incident.timeline or []:
            action = str(entry.get("action", ""))
            if action.startswith("status:") and action.endswith("->resolved"):
                resolved_at = _parse_iso(entry.get("at"))
        if created and resolved_at:
            delta = (resolved_at - created).total_seconds()
            # Tolerate a few seconds of clock skew between the timeline entry and the
            # DB insertion timestamp; a negative delay is clamped to zero.
            if delta >= -5:
                mttr_values.append(max(0.0, delta))

    def _mean(values: list[float]) -> float | None:
        return round(sum(values) / len(values), 1) if values else None

    return {
        "mttd_seconds": _mean(mttd_values),
        "mttd_samples": len(mttd_values),
        "mttr_seconds": _mean(mttr_values),
        "mttr_samples": len(mttr_values),
        "definition": "MTTD = première alerte Blue Team postérieure à l'hypothèse − création de l'hypothèse. MTTR = passage au statut « resolved » − création de l'incident.",
    }


def quality_metrics(db: Session) -> dict[str, Any]:
    alerts = db.query(Alert).all()
    findings = db.query(Finding).all()
    alert_status = Counter(a.status for a in alerts)
    fp_alerts = alert_status.get("false_positive", 0)
    fp_findings = sum(1 for f in findings if f.status == "false_positive")
    fp_rate_alerts = round(100 * fp_alerts / len(alerts), 1) if alerts else None
    fp_rate_findings = round(100 * fp_findings / len(findings), 1) if findings else None
    return {
        "alerts_total": len(alerts),
        "alerts_by_status": dict(alert_status),
        "false_positive_rate_alerts_pct": fp_rate_alerts,
        "alert_accuracy_pct": round(100 - fp_rate_alerts, 1) if fp_rate_alerts is not None else None,
        "findings_total": len(findings),
        "false_positive_rate_findings_pct": fp_rate_findings,
        "definition": "Faux positifs = éléments explicitement marqués « false_positive » par un analyste / total. Précision des alertes = 100 − taux de faux positifs des alertes.",
    }


def purple_metrics(db: Session) -> dict[str, Any]:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "detection": detection_coverage(db),
        "timing": timing_metrics(db),
        "quality": quality_metrics(db),
        "note": "Métriques calculées à partir des résultats Purple Team et des décisions analyste réellement enregistrés.",
    }
