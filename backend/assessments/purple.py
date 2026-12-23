"""Phase 4 - Purple Team: for each Red Team path, expected detection vs real outcome."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Alert, AttackPath
from backend.detection.engine import detection_engine
from backend.security.audit import record_audit


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def evaluate_purple(db: Session, actor: str = "system", run_detection: bool = True) -> dict[str, Any]:
    """Run the real detection rules, then map each hypothesis to detected/missed/not_tested."""
    detection = detection_engine.evaluate(db) if run_detection else None
    paths = db.query(AttackPath).all()
    rows: list[dict[str, Any]] = []
    for path in paths:
        if path.host_id is None:
            result = "not_tested"
            matching: list[Alert] = []
        else:
            created = _utc(path.created_at) or datetime.min.replace(tzinfo=timezone.utc)
            matching = [
                a
                for a in db.query(Alert).filter(Alert.host_id == path.host_id).all()
                if (_utc(a.created_at) or created) >= created
            ]
            result = "detected" if matching else "missed"
        path.purple_result = result
        from backend.knowledge.mitre import lookup

        technique = lookup(path.technique)
        rows.append(
            {
                "path_id": path.id,
                "title": path.title,
                "technique": path.technique,
                "technique_name": technique["name"] if technique else None,
                "technique_tactic": technique["tactic"] if technique else None,
                "detection_expected": path.detection_expected,
                "result": result,
                "matching_alerts": [{"id": a.id, "rule_id": a.rule_id, "severity": a.severity} for a in matching[:3]],
            }
        )
    db.commit()
    summary = {
        "total": len(rows),
        "detected": sum(1 for r in rows if r["result"] == "detected"),
        "missed": sum(1 for r in rows if r["result"] == "missed"),
        "not_tested": sum(1 for r in rows if r["result"] == "not_tested"),
    }
    record_audit(db, actor, "purple.evaluate", details=summary)
    return {
        "detection": detection,
        "summary": summary,
        "rows": sorted(rows, key=lambda r: (r["result"] != "missed", r["title"])),
        "notice": (
            "« detected » = au moins une alerte Blue Team postérieure à l'hypothèse ; "
            "« missed » = aucune détection ; « not_tested » = hypothèse sans hôte."
        ),
    }
