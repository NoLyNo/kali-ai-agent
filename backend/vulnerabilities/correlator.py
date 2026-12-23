"""CVE ↔ detected service correlation with strict evidence/verification statuses."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import ValidationError
from backend.database.models import CVE, Finding, Service
from backend.security.audit import record_audit


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _normalize(text: str | None) -> str:
    return (text or "").lower().strip()


def _version_matches(detected: str | None, affected: list[str], cpe: str | None) -> bool:
    if not detected:
        return False
    ver = _normalize(detected)
    for expr in affected:
        expr_n = _normalize(str(expr))
        if not expr_n or expr_n in ("*", "-"):
            continue
        # exact equals or version prefix (e.g. "1.2" against "1.2.3")
        if ver == expr_n or ver.startswith(expr_n + ".") or expr_n.startswith(ver + "."):
            return True
        if re.search(r"(?<!\d)" + re.escape(ver) + r"(?!\d)", expr_n):
            return True
    if cpe:
        return ver in _normalize(cpe)
    return False


# Public alias: SBOM analysis uses the same documented version heuristics.
version_matches = _version_matches


def _cpe_matches(service: Service, cve: CVE) -> bool:
    product = _normalize(service.product or service.name)
    if len(product) < 3:
        return False
    for cpe in cve.affected_cpe or []:
        cpe_n = _normalize(cpe)
        if product in cpe_n and _version_matches(service.version, cve.affected_versions or [], cpe_n):
            return True
    for expr in cve.affected_versions or []:
        expr_n = _normalize(str(expr))
        if product in expr_n and _version_matches(service.version, cve.affected_versions or [], None):
            return True
    return False


def _history_map(db: Session) -> dict[tuple[str, str], dict[str, int]]:
    """Past analyst decisions per (product, version).

    This is the whole 'learning' mechanism: deterministic reuse of stored
    confirmed/false-positive decisions - no model training, no invention.
    """
    history: dict[tuple[str, str], dict[str, int]] = {}
    rows = (
        db.query(Service.product, Service.version, Finding.status)
        .join(Service, Finding.service_id == Service.id)
        .filter(Finding.status.in_(["confirmed", "false_positive"]))
        .all()
    )
    for product, version, status in rows:
        key = (_normalize(product), _normalize(version))
        entry = history.setdefault(key, {"confirmed": 0, "false_positive": 0})
        entry[status] += 1
    return history


def _learning_signal(history: dict[tuple[str, str], dict[str, int]], service: Service) -> dict[str, Any]:
    key = (_normalize(service.product or service.name), _normalize(service.version))
    entry = history.get(key)
    if not entry:
        return {"signal": "aucun_historique", "confirmed": 0, "false_positive": 0}
    confirmed, false_positive = entry["confirmed"], entry["false_positive"]
    if false_positive > confirmed:
        signal = "historique_faux_positifs"
    elif confirmed > 0:
        signal = "confirmations_passees"
    else:
        signal = "aucun_historique"
    return {
        "signal": signal,
        "confirmed": confirmed,
        "false_positive": false_positive,
        "note": "Apprentissage déterministe à partir des décisions analyste enregistrées (aucun entraînement de modèle).",
    }


def _confidence(service: Service, learning: dict[str, Any]) -> float:
    base = 0.6 if service.version else 0.3
    if (service.evidence or {}).get("verified_exploit"):
        base = 0.9
    base += 0.1 * min(learning.get("confirmed", 0), 2)
    base -= 0.15 * min(learning.get("false_positive", 0), 2)
    return round(max(0.05, min(0.95, base)), 2)


def correlate(db: Session) -> dict[str, Any]:
    """Create/update findings. Banner-only evidence NEVER yields 'confirmed'."""
    services = db.query(Service).filter(Service.state == "open").all()
    cves = db.query(CVE).all()
    if not services or not cves:
        return {"created": 0, "updated": 0, "potential": 0, "unverified": 0, "services": len(services), "cves": len(cves)}

    history = _history_map(db)
    learning_stats = {"adjusted_to_unverified": 0, "reinforced": 0}
    created = updated = potential = unverified = 0
    for service in services:
        for cve in cves:
            if not _cpe_matches(service, cve):
                continue
            existing = (
                db.query(Finding)
                .filter(Finding.host_id == service.host_id, Finding.service_id == service.id, Finding.cve_id == cve.cve_id)
                .first()
            )
            # A banner/product string alone is never proof of exploitability.
            has_proof = bool(service.evidence and service.evidence.get("verified_exploit"))
            status = "confirmed" if has_proof and cve.kev else "potential"
            if not service.version and not service.cpe:
                status = "unverified"
            learning = _learning_signal(history, service)
            if learning["signal"] == "historique_faux_positifs" and status == "potential":
                # Past analyst decisions down-rank this match - never up-rank to confirmed.
                status = "unverified"
                learning_stats["adjusted_to_unverified"] += 1
            elif learning["signal"] == "confirmations_passees":
                learning_stats["reinforced"] += 1
            severity = severity_from_cvss(cve.cvss_score)
            if cve.kev and severity in ("info", "low"):
                severity = "medium"

            # Distribution package: a version match is never a proof (backports).
            from backend.vulnerabilities.backports import backport_note
            from backend.vulnerabilities.evidence import build_evidence, summarize_evidence

            distro_note = backport_note(service.version, None)
            trust = _confidence(service, learning)
            entries = []
            if service.banner:
                entries.append(build_evidence("banner", service.banner[:300], "service_inventory", confidence=min(trust, 0.35)))
            if service.version:
                entries.append(build_evidence("version_match", service.version, "service_inventory", confidence=trust))
            if service.cpe:
                entries.append(build_evidence("cpe_match", service.cpe, "service_inventory", confidence=trust))
            if has_proof:
                entries.append(build_evidence("tool_check", "preuve d'exploitation vérifiée par un analyste", "analyst_review", verified=True, confidence=0.9))

            if existing is None:
                finding = Finding(
                    host_id=service.host_id,
                    service_id=service.id,
                    cve_id=cve.cve_id,
                    title=f"{cve.cve_id} — {service.product or service.name or 'service'} {service.version or ''}".strip(),
                    description=(cve.description or "")[:4000],
                    severity=severity,
                    cvss_score=cve.cvss_score,
                    epss_score=cve.epss_score,
                    kev=cve.kev,
                    status=status,
                    detected_version=service.version,
                    affected_versions=", ".join(str(v) for v in (cve.affected_versions or []))[:500],
                    source=cve.source,
                    evidence={
                        "service_port": service.port,
                        "product": service.product,
                        "detected_version": service.version,
                        "cpe": service.cpe,
                        "matched_cpe": [c for c in (cve.affected_cpe or []) if _normalize(service.product or "") in _normalize(c)][:5],
                        "basis": "service_banner/version_match_only",
                        "confirmed": False,
                        "learning": learning,
                        "confidence": trust,
                        "backport_note": distro_note,
                        "entries": entries,
                        "evidence_summary": summarize_evidence(entries),
                    },
                    recommended_fix=f"Vérifier la version installée et appliquer le correctif constructeur pour {cve.cve_id}.",
                )
                db.add(finding)
                created += 1
            else:
                existing.status = existing.status if existing.status in ("confirmed", "false_positive") else status
                existing.cvss_score = cve.cvss_score
                existing.epss_score = cve.epss_score
                existing.kev = cve.kev
                existing.severity = severity
                updated += 1
            if status == "potential":
                potential += 1
            elif status == "unverified":
                unverified += 1
    db.commit()
    return {
        "created": created,
        "updated": updated,
        "potential": potential,
        "unverified": unverified,
        "services": len(services),
        "cves": len(cves),
        "learning": learning_stats,
    }


ALLOWED_STATUSES = ("potential", "unverified", "confirmed", "false_positive", "accepted_risk", "remediated")


def set_finding_status(db: Session, finding_id: str, status: str, evidence: dict[str, Any], reviewer: str, note: str = "") -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ValueError(f"Finding {finding_id} not found")
    if status not in ALLOWED_STATUSES:
        raise ValidationError("Unknown status", {"status": status, "available": list(ALLOWED_STATUSES)})
    if status == "confirmed" and not (evidence.get("proof") and evidence.get("tool")):
        raise ValidationError(
            "Confirmation requires verifiable tool proof (evidence.proof and evidence.tool)",
            {"finding_id": finding_id},
        )
    if status == "remediated" and not (evidence.get("verification") or {}).get("passed"):
        raise ValidationError(
            "Remediated requires a passing verification (evidence.verification.passed=true)",
            {"finding_id": finding_id},
        )
    if status == "accepted_risk" and len(note.strip()) < 3:
        raise ValidationError("Accepted risk requires a documented justification note", {"finding_id": finding_id})
    finding.status = status
    finding.evidence = {**(finding.evidence or {}), "review_evidence": evidence, "note": note}
    finding.verified_by = reviewer
    finding.verified_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    db.commit()
    db.refresh(finding)
    record_audit(db, reviewer, "finding.status_change", finding_id, details={"status": status, "note": note})
    return finding
