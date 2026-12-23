"""Automation jobs: bounded action types, dry-run planning and controlled execution.

Only non-destructive, policy-checked actions can be scheduled. Anything that
modifies an infrastructure (restore, remediation) stays behind the human
approval workflow and is NOT schedulable.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import AppError, ValidationError
from backend.database.models import ScheduledJob
from backend.network.ip_utils import assert_authorized_target
from backend.security.policy import policy_guard

ACTION_TYPES: dict[str, dict[str, Any]] = {
    "discovery": {"label": "Découverte réseau", "requires_target": True, "active": False},
    "scan": {"label": "Scan de ports/services", "requires_target": True, "active": True},
    "correlate": {"label": "Corrélation CVE", "requires_target": False, "active": False},
    "detection": {"label": "Évaluation des détections", "requires_target": False, "active": False},
    "baseline": {"label": "Baseline d'inventaire", "requires_target": False, "active": False},
    "platform_audit": {"label": "Audit de sécurité de la plateforme", "requires_target": False, "active": False},
}

MIN_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 24 * 60


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def validate_job(action_type: str, target: str | None) -> None:
    if action_type not in ACTION_TYPES:
        raise ValidationError("Unknown automatable action", {"action_type": action_type, "available": sorted(ACTION_TYPES)})
    spec = ACTION_TYPES[action_type]
    if spec["requires_target"]:
        if not target:
            raise ValidationError("This action requires a target", {"action_type": action_type})
    elif target:
        raise ValidationError("This action does not take a target", {"action_type": action_type})


def dry_run(db: Session, job: ScheduledJob) -> dict[str, Any]:
    """Plan a job without executing anything network-related."""
    checks: list[dict[str, Any]] = []
    spec = ACTION_TYPES[job.action_type]
    if spec["requires_target"]:
        try:
            ips = assert_authorized_target(job.target or "", db=db)
            checks.append({"check": "Cible autorisée par la politique", "ok": True, "detail": f"{len(ips)} adresse(s) dans le périmètre"})
        except AppError as exc:
            checks.append({"check": "Cible autorisée par la politique", "ok": False, "detail": exc.message})
    else:
        checks.append({"check": "Cible", "ok": True, "detail": "Non requise pour cette action"})

    if spec["active"]:
        in_observation = policy_guard.mode == "observation" or policy_guard.settings.passive_only
        checks.append({"check": "Mode permet une action active", "ok": not in_observation, "detail": f"mode={policy_guard.mode}, passif={policy_guard.settings.passive_only}"})
        from backend.tools.registry import tool_registry

        scanner_tools = [t for t in tool_registry.status() if t["name"] in {"nmap", "local_tcp_probe"}]
        available = any(t["available"] for t in scanner_tools)
        checks.append({"check": "Outil de scan disponible", "ok": available, "detail": ", ".join(f"{t['name']}={'oui' if t['available'] else t['reason'][:60]}" for t in scanner_tools)})
    else:
        checks.append({"check": "Action non intrusive", "ok": True, "detail": "Aucune modification d'infrastructure"})

    return {
        "job_id": job.id,
        "action_type": job.action_type,
        "target": job.target,
        "dry_run": True,
        "would_execute": all(c["ok"] for c in checks),
        "checks": checks,
        "note": "Simulation : aucune action réseau n'a été exécutée.",
    }


def execute_job(db: Session, job: ScheduledJob, actor: str = "scheduler", dry_run_mode: bool = False) -> dict[str, Any]:
    if dry_run_mode:
        return dry_run(db, job)
    started = _now()
    job.last_status = "running"  # persisted: a crash mid-run is detectable at restart
    db.commit()
    try:
        if job.action_type == "discovery":
            from backend.scanners.discovery import DiscoveryEngine

            out = DiscoveryEngine().discover(db, job.target or "", actor=actor)
            summary = {"tool_used": out.get("tool_used"), "hosts": len(out.get("hosts") or [])}
        elif job.action_type == "scan":
            from backend.scanners.scanner import DEFAULT_PORTS, ScannerEngine

            out = ScannerEngine().scan(db, job.target or "", ports=DEFAULT_PORTS, tool="auto", actor=actor)
            summary = {"tool": out.get("tool"), "services_found": out.get("services_found")}
        elif job.action_type == "correlate":
            from backend.recommendations.engine import generate_recommendations
            from backend.vulnerabilities.correlator import correlate

            out = correlate(db)
            out["recommendations"] = generate_recommendations(db)
            summary = {"created": out.get("created"), "updated": out.get("updated"), "learning": out.get("learning")}
        elif job.action_type == "detection":
            from backend.detection.engine import detection_engine

            out = detection_engine.evaluate(db)
            summary = {"alerts_created": out.get("alerts_created"), "open_alerts": out.get("open_alerts")}
        elif job.action_type == "baseline":
            from backend.assessments.blueteam import compute_baseline

            out = compute_baseline(db, actor=actor)
            summary = {"alerts_created": out.get("alerts_created"), "new_hosts": len((out.get("diff") or {}).get("new_hosts", []))}
        elif job.action_type == "platform_audit":
            from backend.assessments.platform_audit import run_platform_audit

            out = run_platform_audit(db)
            summary = {"global_severity": out.get("global_severity"), "checks": out.get("checks_total")}
        else:  # pragma: no cover - validated at creation
            raise ValidationError("Unknown action", {"action_type": job.action_type})
        status = "ok"
    except Exception as exc:  # noqa: BLE001 - recorded honestly on the job
        out = {"error": f"{type(exc).__name__}: {exc}"[:500]}
        summary = {}
        status = "error"

    finished = _now()
    job.runs_count = (job.runs_count or 0) + 1
    job.last_run_at = started
    job.last_status = status
    job.last_result = {"summary": summary, "duration_seconds": round((finished - started).total_seconds(), 2), **({"error": out.get("error")} if status == "error" else {})}
    job.next_run_at = finished + timedelta(minutes=job.interval_minutes)
    if job.max_runs is not None and job.runs_count >= job.max_runs:
        job.enabled = False
    db.commit()
    db.refresh(job)
    return {"job_id": job.id, "status": status, "result": job.last_result, "runs_count": job.runs_count, "enabled": job.enabled}
