"""Context Intelligence: structured, dated and sourced facts.

Every dynamic infrastructure fact carries its source, observation date,
confidence, freshness and verification status so the assistant can never
present a stale observation as a current fact.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.ai_assistant.contracts.common import Freshness, VerificationStatus
from backend.ai_assistant.contracts.context import SubAgentContextFact
from backend.database.models import (
    CVE,
    Finding,
    Host,
    Mission,
    SecurityIncident,
)

MAX_FACTS = 12


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def freshness_of(value: datetime | None) -> Freshness:
    observed = _utc(value)
    if observed is None:
        return Freshness.UNKNOWN
    age = datetime.now(timezone.utc) - observed
    if age < timedelta(hours=1):
        return Freshness.CURRENT
    if age < timedelta(days=1):
        return Freshness.RECENT
    return Freshness.STALE


def build_context_facts(db: Session, mission_id: str | None = None, limit: int = MAX_FACTS) -> list[SubAgentContextFact]:
    facts: list[SubAgentContextFact] = []

    for host in db.query(Host).order_by(Host.last_seen.desc()).limit(3).all():
        last_seen = _utc(host.last_seen)
        facts.append(
            SubAgentContextFact(
                content=f"Hôte {host.ip} ({host.device_type}) · statut {host.status} · gestion {host.management_status}",
                category="inventory",
                source="database:hosts",
                observed_at=last_seen or datetime.now(timezone.utc),
                confidence=0.9,
                freshness=freshness_of(host.last_seen),
                verification_status=VerificationStatus.VERIFIED if last_seen else VerificationStatus.UNVERIFIED,
                host_id=host.id,
                evidence_ref=f"host:{host.id}",
            )
        )

    critical = db.query(Finding).filter(Finding.severity == "critical", Finding.status != "false_positive").limit(3).all()
    for finding in critical:
        facts.append(
            SubAgentContextFact(
                content=f"Finding critique : {finding.title[:120]} (statut {finding.status})",
                category="vulnerability",
                source="database:findings",
                observed_at=_utc(finding.created_at) or datetime.now(timezone.utc),
                confidence=float((finding.evidence or {}).get("confidence") or 0.5),
                freshness=freshness_of(finding.created_at),
                verification_status=VerificationStatus.VERIFIED if finding.status == "confirmed" else VerificationStatus.UNVERIFIED,
                host_id=finding.host_id,
                evidence_ref=f"finding:{finding.id}",
            )
        )

    for incident in db.query(SecurityIncident).filter(SecurityIncident.status.in_(["new", "investigating", "contained"])).limit(2).all():
        facts.append(
            SubAgentContextFact(
                content=f"Incident {incident.severity} « {incident.title[:100]} » statut {incident.status}",
                category="incident",
                source="database:security_incidents",
                observed_at=_utc(incident.created_at) or datetime.now(timezone.utc),
                confidence=0.8,
                freshness=freshness_of(incident.created_at),
                verification_status=VerificationStatus.VERIFIED,
                evidence_ref=f"incident:{incident.id}",
            )
        )

    if mission_id:
        mission = db.get(Mission, mission_id)
        if mission is not None:
            facts.append(
                SubAgentContextFact(
                    content=f"Mission liée {mission.id} · statut {mission.status} · moteur {mission.engine}",
                    category="mission",
                    source="database:missions",
                    observed_at=_utc(mission.created_at) or datetime.now(timezone.utc),
                    confidence=1.0,
                    freshness=freshness_of(mission.updated_at or mission.created_at),
                    verification_status=VerificationStatus.VERIFIED,
                    evidence_ref=f"mission:{mission.id}",
                )
            )

    latest_cve = db.query(CVE).order_by(CVE.source_fetched_at.desc()).first()
    if latest_cve is not None:
        facts.append(
            SubAgentContextFact(
                content=f"Base CVE : dernière synchronisation {latest_cve.source_fetched_at} ({db.query(CVE).count()} entrées)",
                category="knowledge",
                source="database:cves",
                observed_at=_utc(latest_cve.source_fetched_at) or datetime.now(timezone.utc),
                confidence=0.9,
                freshness=freshness_of(latest_cve.source_fetched_at),
                verification_status=VerificationStatus.VERIFIED,
                evidence_ref=f"cve:{latest_cve.cve_id}",
            )
        )

    facts.sort(key=lambda fact: fact.observed_at, reverse=True)
    return facts[:limit]


def facts_to_summary(facts: list[SubAgentContextFact]) -> dict[str, Any]:
    by_freshness: dict[str, int] = {}
    for fact in facts:
        by_freshness[fact.freshness.value] = by_freshness.get(fact.freshness.value, 0) + 1
    return {
        "count": len(facts),
        "by_freshness": by_freshness,
        "stale": [fact.content[:120] for fact in facts if fact.freshness == Freshness.STALE][:3],
        "sources": sorted({fact.source for fact in facts}),
    }
