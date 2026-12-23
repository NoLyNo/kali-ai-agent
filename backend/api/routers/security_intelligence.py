"""Security Intelligence API: posture measurement and its history."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.database.base import get_db
from backend.database.models import AttackSurfaceFinding, Host, SecurityPostureSnapshot, Service, User
from backend.database.repository import get_or_404
from backend.security.audit import record_audit
from backend.security.rbac import require_permission
from backend.security_intelligence.posture.scoring import evaluate_posture

router = APIRouter(prefix="/api/v1", tags=["security-intelligence"])


class AttackSurfaceAnalyze(BaseModel):
    target: str | None = Field(default=None, max_length=64)


class AttackSurfaceStatus(BaseModel):
    status: str = Field(pattern=r"^(open|mitigated|accepted_risk|false_positive)$")


class AttackPathAnalyze(BaseModel):
    target: str | None = Field(default=None, max_length=64)


class PatchIdentify(BaseModel):
    target: str | None = Field(default=None, max_length=64)


class PatchPlan(BaseModel):
    maintenance_window: str | None = Field(default=None, max_length=64)


def _snapshot_view(snapshot: SecurityPostureSnapshot) -> dict:
    return {
        "snapshot_id": snapshot.id,
        "created_at": snapshot.created_at.isoformat() if snapshot.created_at else None,
        "global_score": snapshot.global_score,
        "sub_scores": snapshot.sub_scores,
        "coverage": snapshot.coverage,
        "weak_points": snapshot.weak_points,
        "priorities": snapshot.priorities,
        "evaluated_by": snapshot.evaluated_by,
    }


@router.post("/security-posture/evaluate")
def posture_evaluate(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    result = evaluate_posture(db, actor.username)
    record_audit(db, actor.username, "posture.evaluate", result["snapshot_id"], details={"global_score": result["global_score"]})
    return result


@router.get("/attack-surface/assets")
def attack_surface_assets(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.attack_surface.analyzer import is_public_ip

    hosts = db.query(Host).all()
    services = db.query(Service).filter(Service.state == "open").all()
    by_host: dict[str, list[Service]] = {}
    for service in services:
        by_host.setdefault(service.host_id, []).append(service)
    return [
        {
            "host_id": host.id,
            "ip": host.ip,
            "hostname": host.hostname,
            "criticality": host.criticality,
            "public_ip": is_public_ip(host.ip),
            "service_count": len(by_host.get(host.id, [])),
            "open_services": [
                {"port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product}
                for s in by_host.get(host.id, [])
            ],
        }
        for host in hosts
    ]


@router.post("/attack-surface/analyze")
def attack_surface_analyze(
    body: AttackSurfaceAnalyze,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.attack_surface.analyzer import analyze_attack_surface

    result = analyze_attack_surface(db, body.target, actor.username)
    record_audit(db, actor.username, "attack_surface.analyze", details={"target": body.target, "findings": result["findings"]})
    return result


@router.get("/attack-surface/findings")
def attack_surface_findings(
    status: str | None = None,
    limit: int = 200,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    query = db.query(AttackSurfaceFinding)
    if status:
        query = query.filter(AttackSurfaceFinding.status == status)
    rows = query.order_by(AttackSurfaceFinding.created_at.desc()).limit(min(max(1, limit), 500)).all()
    ips = {h.id: h.ip for h in db.query(Host).all()}
    return [
        {
            "id": f.id,
            "host_id": f.host_id,
            "ip": ips.get(f.host_id),
            "kind": f.kind,
            "port": f.port,
            "protocol": f.protocol,
            "severity": f.severity,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
            "status": f.status,
            "created_at": f.created_at,
        }
        for f in rows
    ]


@router.patch("/attack-surface/findings/{finding_id}")
def attack_surface_update(
    finding_id: str,
    body: AttackSurfaceStatus,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    finding = get_or_404(db, AttackSurfaceFinding, finding_id)
    finding.status = body.status
    db.commit()
    record_audit(db, actor.username, "attack_surface.status", finding_id, details={"status": body.status})
    return {"id": finding.id, "status": finding.status}


@router.post("/security-intelligence/graph/rebuild")
def graph_rebuild(
    actor: User = Depends(require_permission("configure")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.knowledge_graph.graph import rebuild_graph

    return rebuild_graph(db, actor.username)


@router.get("/security-intelligence/graph/nodes")
def graph_nodes(
    kind: str | None = None,
    q: str | None = None,
    limit: int = 50,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.knowledge_graph.graph import search_nodes

    return {"nodes": search_nodes(db, kind, q, limit)}


@router.get("/security-intelligence/graph/neighbors/{node_id}")
def graph_neighbors(
    node_id: str,
    depth: int = 2,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.knowledge_graph.graph import neighbors

    return neighbors(db, node_id, depth)


@router.post("/security-intelligence/architecture/compare")
def architecture_compare(
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    """Current vs recommended architecture, delegated to the NetworkArchitectAgent."""
    from backend.agents.orchestrator import orchestrator

    return orchestrator.dispatch(db, "NetworkArchitectAgent", "compare_architecture", {}, actor=actor.username)


@router.post("/attack-paths/analyze")
def attack_paths_analyze(
    body: AttackPathAnalyze,
    actor: User = Depends(require_permission("scan")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.attack_paths.analyzer import analyze_attack_paths

    result = analyze_attack_paths(db, body.target, actor.username)
    record_audit(db, actor.username, "attack_paths.analyze", details={"target": body.target, "paths": result["paths_found"]})
    return result


@router.get("/attack-paths")
def attack_paths_list(
    limit: int = 100,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import AttackPath

    rows = db.query(AttackPath).order_by(AttackPath.created_at.desc()).limit(min(max(1, limit), 200)).all()
    return [
        {
            "id": p.id,
            "host_id": p.host_id,
            "title": p.title,
            "description": p.description,
            "technique": p.technique,
            "detection_expected": p.detection_expected,
            "purple_result": p.purple_result,
            "hypothesis": p.hypothesis,
            "steps": p.steps,
            "evidence": p.evidence,
            "created_at": p.created_at,
        }
        for p in rows
    ]


@router.get("/patches")
def list_patches(
    status: str | None = None,
    limit: int = 200,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    from backend.database.models import PatchCandidate

    query = db.query(PatchCandidate)
    if status:
        query = query.filter(PatchCandidate.status == status)
    rows = query.order_by(PatchCandidate.created_at.desc()).limit(min(max(1, limit), 500)).all()
    return [
        {
            "id": p.id,
            "host_id": p.host_id,
            "product": p.product,
            "current_version": p.current_version,
            "fixed_version": p.fixed_version,
            "cve_ids": p.cve_ids,
            "risk_level": p.risk_level,
            "upgrade_risk": p.upgrade_risk,
            "status": p.status,
            "notes": p.notes,
            "dependencies": p.dependencies,
        }
        for p in rows
    ]


@router.post("/patches/identify")
def identify_patches_endpoint(
    body: PatchIdentify,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.patch.intelligence import identify_patches

    return identify_patches(db, body.target, actor.username)


@router.post("/patches/{patch_id}/plan")
def plan_patch_endpoint(
    patch_id: str,
    body: PatchPlan,
    actor: User = Depends(require_permission("analyze")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.patch.intelligence import plan_patch

    return plan_patch(db, patch_id, body.maintenance_window, actor.username)


@router.post("/patches/{patch_id}/approve")
def approve_patch_endpoint(
    patch_id: str,
    actor: User = Depends(require_permission("approve")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.patch.intelligence import approve_patch

    return approve_patch(db, patch_id, actor.username)


@router.post("/patches/{patch_id}/verify")
def verify_patch_endpoint(
    patch_id: str,
    actor: User = Depends(require_permission("backup")),
    db: Session = Depends(get_db),
):
    from backend.security_intelligence.patch.intelligence import verify_patch

    return verify_patch(db, patch_id, actor.username)


@router.get("/security-posture/current")
def posture_current(
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    snapshot = db.query(SecurityPostureSnapshot).order_by(SecurityPostureSnapshot.created_at.desc()).first()
    if snapshot is None:
        return {"snapshot": None, "note": "Aucune évaluation de posture encore exécutée."}
    return _snapshot_view(snapshot)


@router.get("/security-posture/history")
def posture_history(
    limit: int = 30,
    _: User = Depends(require_permission("read")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityPostureSnapshot)
        .order_by(SecurityPostureSnapshot.created_at.desc())
        .limit(min(max(1, limit), 200))
        .all()
    )
    rows = list(reversed(rows))
    return {
        "history": [
            {"snapshot_id": r.id, "created_at": r.created_at.isoformat() if r.created_at else None, "global_score": r.global_score, "sub_scores": r.sub_scores}
            for r in rows
        ],
        "evolution": None if len(rows) < 2 else round((rows[-1].global_score or 0) - (rows[0].global_score or 0), 1),
    }
