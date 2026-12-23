"""Risk prioritization: a justified multi-factor score.

CVSS, EPSS and KEV are distinct signals and are never conflated:
- CVSS: intrinsic severity of the vulnerability.
- EPSS: estimated probability of exploitation in the next 30 days.
- KEV: exploitation observed in the wild (CISA).

Every score comes with its factors, their contributions and the missing data.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Finding, Host, Service

WEIGHTS: dict[str, float] = {
    "cvss": 0.30,
    "epss": 0.25,
    "kev": 0.20,
    "exposure": 0.15,
    "criticality": 0.05,
    "confidence": 0.05,
}

BANDS: tuple[tuple[float, str, str], ...] = (
    (75.0, "P1", "critical"),
    (55.0, "P2", "high"),
    (35.0, "P3", "medium"),
    (15.0, "P4", "low"),
    (0.0, "P5", "info"),
)

CRITICALITY_SCORES = {"critical": 1.0, "high": 0.8, "medium": 0.6, "low": 0.4, "unknown": 0.3}
EXCLUDED_STATUSES = {"false_positive"}


def _band(score: float) -> tuple[str, str]:
    for threshold, band, label in BANDS:
        if score >= threshold:
            return band, label
    return "P5", "info"


def _exposure(db: Session, finding: Finding) -> tuple[float, str]:
    service = db.get(Service, finding.service_id) if finding.service_id else None
    if service is None:
        return 0.3, "service inconnu → valeur neutre"
    if service.state == "open":
        return 1.0, f"service {service.port}/{service.protocol} joignable"
    return 0.5, f"service {service.state} sur {service.port}/{service.protocol}"


def assess_finding(db: Session, finding: Finding) -> dict[str, Any]:
    if finding.status in EXCLUDED_STATUSES:
        return {
            "finding_id": finding.id,
            "cve_id": finding.cve_id,
            "title": finding.title,
            "excluded": True,
            "excluded_reason": f"statut {finding.status} : exclu de la priorisation",
            "score": None,
            "band": None,
            "factors": [],
            "missing_factors": [],
            "penalties": [],
            "explanation": "Un faux positif n'est pas priorisé.",
        }

    host = db.get(Host, finding.host_id) if finding.host_id else None
    criticality = CRITICALITY_SCORES.get((host.criticality if host else "unknown") or "unknown", 0.3)
    exposure, exposure_reason = _exposure(db, finding)
    confidence = float((finding.evidence or {}).get("confidence") or 0.3)
    missing: list[str] = []

    cvss = finding.cvss_score
    if cvss is None:
        missing.append("CVSS absent → 0")
        cvss_value = 0.0
    else:
        cvss_value = max(0.0, min(cvss / 10.0, 1.0))

    epss = finding.epss_score
    if epss is None:
        missing.append("EPSS absent → valeur neutre 0.1")
        epss_value = 0.1
    else:
        epss_value = max(0.0, min(float(epss), 1.0))

    kev_value = 1.0 if finding.kev else 0.0

    factors = [
        {"name": "CVSS", "value": finding.cvss_score, "normalized": round(cvss_value, 2), "weight": WEIGHTS["cvss"], "contribution": round(100 * WEIGHTS["cvss"] * cvss_value, 1), "explanation": "gravité intrinsèque de la vulnérabilité" if cvss is not None else "donnée absente"},
        {"name": "EPSS", "value": finding.epss_score, "normalized": round(epss_value, 2), "weight": WEIGHTS["epss"], "contribution": round(100 * WEIGHTS["epss"] * epss_value, 1), "explanation": "probabilité d'exploitation estimée" if epss is not None else "donnée absente"},
        {"name": "KEV", "value": bool(finding.kev), "normalized": kev_value, "weight": WEIGHTS["kev"], "contribution": round(100 * WEIGHTS["kev"] * kev_value, 1), "explanation": "exploitation observée dans la nature" if finding.kev else "non listé au catalogue KEV"},
        {"name": "Exposition", "value": exposure, "normalized": round(exposure, 2), "weight": WEIGHTS["exposure"], "contribution": round(100 * WEIGHTS["exposure"] * exposure, 1), "explanation": exposure_reason},
        {"name": "Criticité équipement", "value": host.criticality if host else "unknown", "normalized": criticality, "weight": WEIGHTS["criticality"], "contribution": round(100 * WEIGHTS["criticality"] * criticality, 1), "explanation": "criticité métier de l'équipement"},
        {"name": "Confiance correspondance", "value": confidence, "normalized": round(confidence, 2), "weight": WEIGHTS["confidence"], "contribution": round(100 * WEIGHTS["confidence"] * confidence, 1), "explanation": "indice de confiance de la détection (bannière ≠ preuve)"},
    ]

    penalties: list[dict[str, Any]] = []
    if (finding.evidence or {}).get("compensating_measures"):
        penalties.append({"name": "Mesures compensatoires", "points": -10, "explanation": "mesures compensatoires documentées"})

    raw = sum(f["contribution"] for f in factors) + sum(p["points"] for p in penalties)
    score = round(max(0.0, min(100.0, raw)), 1)
    band, label = _band(score)
    if finding.status == "accepted_risk":
        band, label = f"{band} (risque accepté)", label

    return {
        "finding_id": finding.id,
        "cve_id": finding.cve_id,
        "title": finding.title[:160],
        "host_id": finding.host_id,
        "host_ip": host.ip if host else None,
        "status": finding.status,
        "severity": finding.severity,
        "excluded": False,
        "score": score,
        "band": band,
        "band_label": label,
        "factors": factors,
        "missing_factors": missing,
        "penalties": penalties,
        "explanation": (
            f"Priorité {band} ({score}/100) : "
            + ", ".join(f"{f['name']}={f['contribution']}" for f in factors)
            + (f" · pénalités {sum(p['points'] for p in penalties)}" if penalties else "")
            + (" · KEV : exploitation connue" if finding.kev else "")
        ),
    }


def prioritize_findings(db: Session, limit: int = 50) -> dict[str, Any]:
    findings = db.query(Finding).all()
    assessed = [assess_finding(db, f) for f in findings]
    included = [a for a in assessed if not a["excluded"]]
    included.sort(key=lambda a: a["score"] or 0, reverse=True)
    bands: dict[str, int] = {}
    for item in included:
        key = (item["band"] or "").split(" ")[0]
        bands[key] = bands.get(key, 0) + 1
    missing_data = sum(1 for item in included if item["missing_factors"])
    return {
        "total_findings": len(findings),
        "excluded": len(assessed) - len(included),
        "bands": bands,
        "with_missing_data": missing_data,
        "weights": WEIGHTS,
        "formula": "score = 100 × Σ(poids × facteur normalisé) + pénalités, borné à 0-100",
        "findings": included[: min(max(1, limit), 200)],
        "note": "CVSS, EPSS et KEV sont trois signaux distincts ; chaque score est justifié facteur par facteur.",
    }
