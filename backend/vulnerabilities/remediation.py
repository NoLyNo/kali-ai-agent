"""Remediation: sourced plans, human approval, controlled execution and verification.

Nothing is ever applied automatically. The platform can only VERIFY the state
after a human fix (no remote-write tool exists in this deployment), and any
configuration change goes through the existing approved restore workflow.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import Conflict, Forbidden, NotFound, ValidationError
from backend.database.models import (
    ApprovalRequest,
    CVE,
    ConfigBackup,
    Finding,
    Host,
    Recommendation,
    RemediationExecution,
    RemediationPlan,
    Service,
    VerificationResult,
)
from backend.security.audit import record_audit


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_plan(db: Session, finding_id: str, actor: str) -> RemediationPlan:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise NotFound("Finding not found", {"finding_id": finding_id})
    if finding.status == "false_positive":
        raise ValidationError("A false positive needs no remediation plan", {"finding_id": finding_id})

    host = db.get(Host, finding.host_id) if finding.host_id else None
    service = db.get(Service, finding.service_id) if finding.service_id else None
    recommendation = db.query(Recommendation).filter(Recommendation.finding_id == finding.id).first()
    cve = db.get(CVE, finding.cve_id) if finding.cve_id else None

    sources: list[str] = []
    if recommendation and recommendation.sources:
        sources.extend(str(s) for s in recommendation.sources if s)
    if cve and cve.reference_urls:
        sources.extend(str(u) for u in cve.reference_urls[:3])
    official_source = sources[0] if sources else ""

    solution = (
        recommendation.solution
        if recommendation
        else f"Mettre à jour {service.product or 'le logiciel'} vers une version corrigée par le constructeur, ou restreindre l'accès au service."
    )
    if not official_source:
        solution += " Aucune commande n'est fournie : vérifier la documentation officielle du constructeur avant toute modification."

    plan = RemediationPlan(
        finding_id=finding.id,
        host_id=host.id if host else None,
        recommendation_id=recommendation.id if recommendation else None,
        status="draft",
        priority=recommendation.priority if recommendation else ("P1" if finding.severity == "critical" else "P3"),
        problem=(
            f"{finding.title} sur {host.ip if host else 'hôte inconnu'}"
            + (f" (service {service.port}/{service.protocol})" if service else "")
        )[:4000],
        justification=(
            f"Sévérité {finding.severity} · CVSS {finding.cvss_score} · EPSS {finding.epss_score} · KEV {bool(finding.kev)} · statut {finding.status}. "
            "Les scores CVSS, EPSS et KEV sont des signaux distincts."
        ),
        recommended_solution=solution[:4000],
        official_source=official_source[:2000],
        potential_impact=(recommendation.potential_impact if recommendation else "Indisponibilité possible du service pendant la mise à jour.")[:4000],
        regression_risk="medium",
        prerequisites=["Fenêtre de maintenance", "Sauvegarde de la configuration avant modification", "Accès administrateur à l'équipement"],
        rollback_procedure=(recommendation.rollback_procedure if recommendation else "Restaurer la configuration sauvegardée (hash vérifié, approbation admin).")[:4000],
        validation_method=(
            f"Revérifier le port {service.port}/{service.protocol} et le statut du finding après correction."
            if service
            else "Revérifier le statut du finding après correction."
        ),
        commands_verified=False,
        created_by=actor,
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    record_audit(db, actor, "remediation.plan_created", plan.id, details={"finding_id": finding.id, "official_source": bool(official_source)})
    return plan


def approve_plan(db: Session, plan_id: str, decision: str, justification: str, actor: str) -> dict[str, Any]:
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise NotFound("Remediation plan not found", {"plan_id": plan_id})
    if plan.status not in {"draft", "pending_approval", "rejected"}:
        raise Conflict("Plan already decided", {"status": plan.status})
    if decision not in {"approve", "reject"}:
        raise ValidationError("Decision must be approve or reject", {"decision": decision})

    request = ApprovalRequest(
        action_type="remediation_plan",
        target_type="remediation_plan",
        target_id=plan.id,
        justification=justification[:1000],
        payload={"finding_id": plan.finding_id, "source": plan.official_source[:300]},
        status="approved" if decision == "approve" else "rejected",
        requested_by=plan.created_by or actor,
        decided_by=actor,
        decided_at=_now(),
    )
    db.add(request)
    db.commit()
    db.refresh(request)

    plan.approval_id = request.id
    plan.status = "approved" if decision == "approve" else "rejected"
    db.commit()
    db.refresh(plan)
    record_audit(db, actor, f"remediation.{decision}", plan.id, details={"justification": justification[:500]})
    return {"plan_id": plan.id, "status": plan.status, "approval_id": request.id, "decided_by": actor}


def _verify(db: Session, plan: RemediationPlan, actor: str) -> VerificationResult:
    """Real post-remediation check: probe the service port again and record the state."""
    finding = db.get(Finding, plan.finding_id)
    host = db.get(Host, plan.host_id) if plan.host_id else (db.get(Host, finding.host_id) if finding else None)
    service = db.get(Service, finding.service_id) if finding and finding.service_id else None
    details: dict[str, Any] = {"checked_at": _now().isoformat()}
    method = "inventory_state"

    if finding is None or host is None:
        details.update({"reason": "finding ou hôte introuvable", "conclusive": False})
        passed = False
    elif finding.status in {"false_positive", "remediated"}:
        details.update({"reason": f"finding déjà {finding.status}", "conclusive": True})
        passed = True
    elif service is None:
        details.update({"reason": "aucun service lié : vérification manuelle requise", "conclusive": False})
        passed = False
    else:
        method = "tcp_probe"
        from backend.tools.registry import tool_registry

        probe = tool_registry.execute("local_tcp_probe", {"target": host.ip, "port": service.port, "timeout_ms": 400, "banner": True}, actor=actor, db=db)
        state = probe.parsed.get("state") if probe.status == "ok" else "unreachable"
        banner = (probe.parsed.get("banner") or "") if probe.status == "ok" else ""
        details.update(
            {
                "host": host.ip,
                "port": service.port,
                "protocol": service.protocol,
                "state": state,
                "banner": banner[:200],
                "probe_status": probe.status,
                "probe_error": probe.error or None,
                "conclusive": probe.status == "ok",
            }
        )
        # The exposed service must be closed (or filtered) for the verification to pass.
        passed = probe.status == "ok" and state != "open"

    result = VerificationResult(plan_id=plan.id, method=method, passed=bool(passed), details=details, verified_by=actor)
    db.add(result)
    db.commit()
    db.refresh(result)
    return result


def execute_plan(db: Session, plan_id: str, actor: str) -> dict[str, Any]:
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise NotFound("Remediation plan not found", {"plan_id": plan_id})
    if plan.status != "approved":
        raise Forbidden("Plan requires human approval before execution", {"status": plan.status})
    if plan.approval_id:
        request = db.get(ApprovalRequest, plan.approval_id)
        if request is None or request.status != "approved":
            raise Forbidden("Approval is not valid", {"approval_id": plan.approval_id})

    host = db.get(Host, plan.host_id) if plan.host_id else None
    if host is not None:
        from backend.security.policy import PolicyGuard

        PolicyGuard().assert_target_authorized(host.ip, db=db)

    backup = (
        db.query(ConfigBackup)
        .filter(ConfigBackup.host_id == host.id, ConfigBackup.status == "ok")
        .order_by(ConfigBackup.created_at.desc())
        .first()
        if host is not None
        else None
    )

    plan.status = "verifying"
    db.commit()
    execution = RemediationExecution(plan_id=plan.id, status="running", backup_id=backup.id if backup else None, actor=actor)
    db.add(execution)
    db.commit()
    db.refresh(execution)

    verification = _verify(db, plan, actor)
    if verification.passed:
        execution.status = "completed"
        plan.status = "completed"
        finding = db.get(Finding, plan.finding_id)
        if finding is not None and finding.status not in {"false_positive", "remediated"}:
            from backend.vulnerabilities.correlator import set_finding_status

            set_finding_status(
                db,
                finding.id,
                "remediated",
                {"verification": {"passed": True, "method": verification.method, "result_id": verification.id}},
                actor,
                note="Vérification post-remédiation réussie",
            )
    else:
        execution.status = "verification_failed"
        plan.status = "failed"
    execution.finished_at = _now()
    execution.output_summary = (
        f"Vérification {'réussie' if verification.passed else 'échouée'} ({verification.method}) : "
        f"{verification.details.get('state') or verification.details.get('reason')}"
    )[:2000]
    db.commit()
    db.refresh(execution)
    db.refresh(plan)
    record_audit(db, actor, "remediation.executed", plan.id, details={"execution_id": execution.id, "verification_passed": verification.passed})
    return {
        "plan_id": plan.id,
        "plan_status": plan.status,
        "execution": {"id": execution.id, "status": execution.status, "backup_id": execution.backup_id, "summary": execution.output_summary},
        "verification": {"id": verification.id, "method": verification.method, "passed": verification.passed, "details": verification.details},
        "note": "Aucune modification distante n'est appliquée automatiquement : la correction est réalisée par un humain (ou via la restauration approuvée), la plateforme vérifie ensuite l'état.",
    }


def verify_plan(db: Session, plan_id: str, actor: str) -> dict[str, Any]:
    plan = db.get(RemediationPlan, plan_id)
    if plan is None:
        raise NotFound("Remediation plan not found", {"plan_id": plan_id})
    verification = _verify(db, plan, actor)
    record_audit(db, actor, "remediation.verified", plan.id, details={"passed": verification.passed, "method": verification.method})
    return {"plan_id": plan.id, "verification": {"id": verification.id, "method": verification.method, "passed": verification.passed, "details": verification.details}}
