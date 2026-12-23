"""14. Compliance Agent: technical control self-assessment.

This is an evidence-based checklist - NOT a certification. Each control is
pass/fail/warn with a verifiable proof.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.assessments.platform_audit import run_platform_audit
from backend.database.models import ConfigBackup, SecurityIncident, User


class ComplianceAgent(BaseAgent):
    name = "ComplianceAgent"
    actions = ("evaluate",)
    required_permission = "read"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        audit = run_platform_audit(db)
        checks = {c["id"]: c for c in audit["checks"]}

        def control(name: str, status: str, evidence: str, reference: str) -> dict[str, Any]:
            return {"control": name, "status": status, "evidence": evidence, "reference": reference}

        admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).all()
        mfa_admins = [u for u in admins if u.mfa_enabled]
        mfa_status = "pass" if admins and len(mfa_admins) == len(admins) else "warn" if mfa_admins else "fail"

        backups_ok = db.query(ConfigBackup).filter(ConfigBackup.status == "ok").count()
        incidents_open = db.query(SecurityIncident).filter(SecurityIncident.status.in_(["new", "investigating", "contained"])).count()

        controls = [
            control("Secret JWT non d'exemple et robuste", "pass" if checks.get("JWT_SECRET", {}).get("status") == "pass" else "fail", checks.get("JWT_SECRET", {}).get("proof", ""), "SECURITY_DESIGN"),
            control("MFA des administrateurs", mfa_status, f"{len(mfa_admins)}/{len(admins)} admin(s) avec MFA", "NIST IA-2 / ISO A.5.17"),
            control("RBAC avec moindre privilège", "pass" if checks.get("RBAC", {}).get("status") == "pass" else "warn", checks.get("RBAC", {}).get("proof", ""), "ISO A.8.2"),
            control("Journal d'audit actif", "pass" if checks.get("AUDIT_LOG", {}).get("status") == "pass" else "warn", checks.get("AUDIT_LOG", {}).get("proof", ""), "ISO A.8.15"),
            control("Validation des arguments d'outils", "pass" if checks.get("ARG_VALIDATION", {}).get("status") == "pass" else "fail", checks.get("ARG_VALIDATION", {}).get("proof", ""), "OWASP ASVS 5.1"),
            control("Aucune exécution shell arbitraire", "pass" if checks.get("NO_SHELL", {}).get("status") == "pass" else "fail", checks.get("NO_SHELL", {}).get("proof", ""), "OWASP ASVS 5.3"),
            control("Écoute réseau restreinte", "pass" if checks.get("BIND", {}).get("status") == "pass" else "warn", checks.get("BIND", {}).get("proof", ""), "ISO A.8.20"),
            control("Dépendances conformes aux minimums", "pass" if checks.get("DEPS_OK") or checks.get("DEPS_OUTDATED", {}).get("status") != "fail" else "fail", (checks.get("DEPS_OK") or checks.get("DEPS_OUTDATED") or {}).get("proof", ""), "ISO A.8.8"),
            control("Sauvegardes de configuration disponibles", "pass" if backups_ok > 0 else "warn", f"{backups_ok} sauvegarde(s) valide(s) chiffrée(s)", "ISO A.8.13"),
            control("Incidents ouverts suivis", "pass" if incidents_open == 0 else "warn", f"{incidents_open} incident(s) ouvert(s)", "ISO A.5.25"),
        ]
        passed = sum(1 for c in controls if c["status"] == "pass")
        score = round(100 * passed / len(controls), 1)
        overall = "conforme" if score >= 90 else "partiel" if score >= 60 else "non conforme"
        return {
            "controls": controls,
            "passed": passed,
            "total": len(controls),
            "score_pct": score,
            "overall": overall,
            "platform_severity": audit["global_severity"],
            "note": "Auto-évaluation technique fondée sur des preuves vérifiables ; ce n'est pas une certification.",
        }
