"""Security Knowledge Graph on the relational database (no graph DB needed).

The graph is rebuilt on demand from the real tables - it is a queryable index,
not a parallel source of truth. Nodes are deduplicated on (kind, ref_id).
"""

from __future__ import annotations

from collections import Counter, deque
from typing import Any

from sqlalchemy.orm import Session

from backend.core.errors import NotFound
from backend.database.models import (
    Alert,
    AttackPath,
    CVE,
    ConfigBackup,
    Finding,
    GraphEdge,
    GraphNode,
    Host,
    PatchCandidate,
    Recommendation,
    SBOMFinding,
    SecurityIncident,
    Service,
    SoftwareComponent,
)
from backend.security.audit import record_audit

MAX_PER_KIND = 2000
MAX_NEIGHBOR_NODES = 100
KINDS = ("asset", "service", "software", "cve", "finding", "config", "incident", "alert", "patch", "recommendation")


class _Builder:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.nodes_created = 0
        self.edges_created = 0
        self._nodes: dict[tuple[str, str], GraphNode] = {}

    def node(self, kind: str, ref_id: str, label: str, data: dict | None = None) -> GraphNode:
        key = (kind, str(ref_id))
        if key in self._nodes:
            return self._nodes[key]
        existing = self.db.query(GraphNode).filter(GraphNode.kind == kind, GraphNode.ref_id == str(ref_id)).first()
        if existing is None:
            existing = GraphNode(kind=kind, ref_id=str(ref_id), label=label[:256], data=data or {})
            self.db.add(existing)
            self.db.flush()
            self.nodes_created += 1
        else:
            existing.label = label[:256]
        self._nodes[key] = existing
        return existing

    def edge(self, source: GraphNode, target: GraphNode, relation: str, weight: float = 1.0, evidence: dict | None = None) -> None:
        existing = (
            self.db.query(GraphEdge)
            .filter(GraphEdge.source_id == source.id, GraphEdge.target_id == target.id, GraphEdge.relation == relation)
            .first()
        )
        if existing is None:
            self.db.add(GraphEdge(source_id=source.id, target_id=target.id, relation=relation, weight=weight, evidence=evidence or {}))
            self.edges_created += 1


def rebuild_graph(db: Session, actor: str = "system") -> dict[str, Any]:
    builder = _Builder(db)
    hosts = db.query(Host).limit(MAX_PER_KIND).all()
    host_nodes = {h.id: builder.node("asset", h.id, f"{h.ip}{' · ' + h.hostname if h.hostname else ''}", {"ip": h.ip, "criticality": h.criticality}) for h in hosts}

    for service in db.query(Service).limit(MAX_PER_KIND).all():
        service_node = builder.node("service", service.id, f"{service.host_id[:6]}:{service.port}/{service.protocol}", {"port": service.port, "state": service.state})
        if service.host_id in host_nodes:
            builder.edge(host_nodes[service.host_id], service_node, "exposes")

    for component in db.query(SoftwareComponent).limit(MAX_PER_KIND).all():
        software_node = builder.node("software", component.id, f"{component.name} {component.version}", {"purl": component.purl, "cpe": component.cpe})

    for cve in db.query(CVE).limit(MAX_PER_KIND).all():
        builder.node("cve", cve.cve_id, cve.cve_id, {"cvss": cve.cvss_score, "kev": bool(cve.kev)})

    for finding in db.query(Finding).limit(MAX_PER_KIND).all():
        finding_node = builder.node("finding", finding.id, finding.title[:120], {"severity": finding.severity, "status": finding.status})
        asset = host_nodes.get(finding.host_id or "")
        if asset is not None:
            builder.edge(finding_node, asset, "on_asset")
        if finding.cve_id:
            cve_node = builder.node("cve", finding.cve_id, finding.cve_id)
            builder.edge(finding_node, cve_node, "matches", weight=finding.cvss_score or 1.0)

    for sbom_finding in db.query(SBOMFinding).limit(MAX_PER_KIND).all():
        if not sbom_finding.cve_id:
            continue
        cve_node = builder.node("cve", sbom_finding.cve_id, sbom_finding.cve_id)
        software_node = builder.node("software", sbom_finding.component_id, sbom_finding.component_id[:120])
        builder.edge(cve_node, software_node, "affects", weight=1.0, evidence={"kind": sbom_finding.kind})

    for backup in db.query(ConfigBackup).limit(MAX_PER_KIND).all():
        config_node = builder.node("config", backup.id, f"config {backup.vendor_adapter}", {"status": backup.status})
        if backup.host_id in host_nodes:
            builder.edge(host_nodes[backup.host_id], config_node, "has_config")

    for incident in db.query(SecurityIncident).limit(MAX_PER_KIND).all():
        incident_node = builder.node("incident", incident.id, incident.title[:120], {"severity": incident.severity, "status": incident.status})
        if incident.host_id in host_nodes:
            builder.edge(incident_node, host_nodes[incident.host_id], "observed_on")

    for alert in db.query(Alert).filter(Alert.host_id.isnot(None)).limit(MAX_PER_KIND).all():
        alert_node = builder.node("alert", alert.id, alert.title[:120], {"severity": alert.severity, "status": alert.status})
        if alert.host_id in host_nodes:
            builder.edge(alert_node, host_nodes[alert.host_id], "observed_on")

    for patch in db.query(PatchCandidate).limit(MAX_PER_KIND).all():
        patch_node = builder.node("patch", patch.id, f"{patch.product} → {patch.fixed_version}", {"status": patch.status})
        if patch.host_id in host_nodes:
            builder.edge(patch_node, host_nodes[patch.host_id], "targets")
        for cve_id in (patch.cve_ids or [])[:5]:
            builder.edge(patch_node, builder.node("cve", cve_id, cve_id), "fixes")

    for recommendation in db.query(Recommendation).limit(MAX_PER_KIND).all():
        rec_node = builder.node("recommendation", recommendation.id, recommendation.title[:120], {"priority": recommendation.priority, "approved": bool(recommendation.approved)})
        if recommendation.finding_id:
            builder.edge(rec_node, builder.node("finding", recommendation.finding_id, recommendation.finding_id), "recommended_for")

    for path in db.query(AttackPath).limit(MAX_PER_KIND).all():
        if path.host_id in host_nodes:
            path_node = builder.node("alert", f"attack-path:{path.id}", path.title[:120], {"hypothesis": True, "technique": path.technique})
            builder.edge(path_node, host_nodes[path.host_id], "observed_on")

    db.commit()
    kind_counts = Counter(row[0] for row in db.query(GraphNode.kind).all())
    relation_counts = Counter(row[0] for row in db.query(GraphEdge.relation).all())
    record_audit(db, actor, "graph.rebuild", details={"nodes_created": builder.nodes_created, "edges_created": builder.edges_created})
    return {
        "nodes_created": builder.nodes_created,
        "edges_created": builder.edges_created,
        "nodes_total": sum(kind_counts.values()),
        "edges_total": sum(relation_counts.values()),
        "kinds": dict(kind_counts),
        "relations": dict(relation_counts),
        "note": "Graphe reconstruit depuis les tables réelles ; les nœuds sont dédupliqués (kind, ref_id).",
    }


def search_nodes(db: Session, kind: str | None = None, q: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    query = db.query(GraphNode)
    if kind:
        query = query.filter(GraphNode.kind == kind)
    if q:
        query = query.filter(GraphNode.label.ilike(f"%{q}%"))
    rows = query.order_by(GraphNode.kind, GraphNode.label).limit(min(max(1, limit), 200)).all()
    return [{"id": n.id, "kind": n.kind, "ref_id": n.ref_id, "label": n.label, "data": n.data} for n in rows]


def neighbors(db: Session, node_id: str, depth: int = 2, limit: int = MAX_NEIGHBOR_NODES) -> dict[str, Any]:
    start = db.get(GraphNode, node_id)
    if start is None:
        raise NotFound("Graph node not found", {"node_id": node_id})
    depth = min(max(1, depth), 3)
    limit = min(max(1, limit), MAX_NEIGHBOR_NODES)
    visited = {start.id: start}
    edges_seen: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start.id, 0)])
    while queue:
        current_id, current_depth = queue.popleft()
        if current_depth >= depth or len(visited) >= limit:
            continue
        outgoing = db.query(GraphEdge).filter((GraphEdge.source_id == current_id) | (GraphEdge.target_id == current_id)).all()
        for edge in outgoing:
            if edge.id in edges_seen:
                continue
            edges_seen.add(edge.id)
            other_id = edge.target_id if edge.source_id == current_id else edge.source_id
            if other_id not in visited:
                other = db.get(GraphNode, other_id)
                if other is not None:
                    visited[other.id] = other
                    queue.append((other.id, current_depth + 1))
            if len(visited) >= limit:
                break
    return {
        "start": {"id": start.id, "kind": start.kind, "label": start.label},
        "depth": depth,
        "nodes": [{"id": n.id, "kind": n.kind, "label": n.label} for n in visited.values()],
        "edges": [
            {"source": e.source_id, "target": e.target_id, "relation": e.relation, "weight": e.weight}
            for e in db.query(GraphEdge).filter(GraphEdge.id.in_(edges_seen)).all()
        ] if edges_seen else [],
        "truncated": len(visited) >= limit,
    }
