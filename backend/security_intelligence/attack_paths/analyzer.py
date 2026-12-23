"""Attack path analysis over the real topology.

A path is a HYPOTHESIS deduced from observed data (open services, correlated
findings, topology links). It is never presented as a real compromise, and
nothing is exploited.
"""

from __future__ import annotations

from statistics import mean
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import AttackPath, Finding, Host, Service, TopologyEdge
from backend.network.ip_utils import assert_authorized_target
from backend.security.policy import PolicyGuard

MAX_DEPTH = 4
MAX_PATHS = 20

SENSITIVE_PORTS = {22, 161, 445, 3389, 3306, 5432, 6379, 9200}

TECHNIQUE_BY_PORT = {
    445: "T1021.002 (SMB/Windows Admin Shares)",
    22: "T1021.004 (SSH)",
    3389: "T1021.001 (Remote Desktop Protocol)",
    3306: "T1190 (Exploit Public-Facing Application)",
    5432: "T1190 (Exploit Public-Facing Application)",
    161: "T1602 (Data from Configuration Repository)",
}


def _profile(db: Session, host: Host) -> dict[str, Any]:
    services = db.query(Service).filter(Service.host_id == host.id, Service.state == "open").all()
    findings = db.query(Finding).filter(Finding.host_id == host.id, Finding.status != "false_positive").all()
    sensitive = sorted({s.port for s in services if s.port in SENSITIVE_PORTS})
    cvss = [f.cvss_score for f in findings if f.cvss_score is not None]
    score = (mean(cvss) * 10 if cvss else 0.0) + 10 * len(sensitive) + 5 * len(services)
    return {
        "id": host.id,
        "ip": host.ip,
        "services": sorted(s.port for s in services),
        "sensitive_ports": sensitive,
        "findings": len(findings),
        "score": round(min(100.0, score), 1),
    }


def _paths(adjacency: dict[str, set[str]], profiles: dict[str, dict], starts: list[str]) -> list[list[str]]:
    found: list[list[str]] = []
    for start in starts:
        frontier: list[list[str]] = [[start]]
        while frontier:
            path = frontier.pop(0)
            if len(path) >= MAX_DEPTH:
                continue
            for neighbor in sorted(adjacency.get(path[-1], ())):
                if neighbor in path:
                    continue
                new_path = [*path, neighbor]
                if profiles.get(neighbor, {}).get("sensitive_ports"):
                    found.append(new_path)
                frontier.append(new_path)
    best: dict[tuple[str, str], list[str]] = {}
    for path in found:
        key = (path[0], path[-1])
        if key not in best or len(path) < len(best[key]):
            best[key] = path
    return sorted(best.values(), key=lambda p: -mean(profiles[h]["score"] for h in p))[:MAX_PATHS]


def _persist(db: Session, profiles: dict[str, dict], path: list[str]) -> AttackPath:
    start = profiles[path[0]]
    end = profiles[path[-1]]
    title = "Chemin de propagation: " + " → ".join(profiles[h]["ip"] for h in path)
    existing = db.query(AttackPath).filter(AttackPath.host_id == start["id"], AttackPath.title == title).first()
    technique = "T1046 (Network Service Discovery)"
    for hop in path:
        for port in profiles[hop]["sensitive_ports"]:
            if port in TECHNIQUE_BY_PORT:
                technique = TECHNIQUE_BY_PORT[port]
                break
    path_score = round(mean(profiles[h]["score"] for h in path), 1)
    steps = [
        f"{index + 1}. {profiles[hop]['ip']} : services {profiles[hop]['services'] or 'aucun'} · score {profiles[hop]['score']} · {profiles[hop]['findings']} finding(s)"
        for index, hop in enumerate(path)
    ]
    evidence = {
        "hypothesis": True,
        "basis": "topologie enregistrée + services réellement ouverts",
        "hops": [profiles[h]["ip"] for h in path],
        "path_score": path_score,
        "sensitive_endpoint_ports": end["sensitive_ports"],
        "note": "Hypothèse déduite de l'inventaire, aucune compromission constatée.",
    }
    if existing is not None:
        existing.evidence = evidence
        existing.steps = steps
        existing.technique = technique
        db.commit()
        db.refresh(existing)
        return existing
    attack_path = AttackPath(
        host_id=start["id"],
        title=title,
        description=f"Propagation plausible de {start['ip']} vers {end['ip']} via {len(path) - 2} intermédiaire(s).",
        technique=technique,
        detection_expected="Alerte de nouveau service, connexions inhabituelles, findings corrélés sur les hôtes du chemin",
        steps=steps,
        evidence=evidence,
        hypothesis=True,
        purple_result="not_tested",
    )
    db.add(attack_path)
    db.commit()
    db.refresh(attack_path)
    return attack_path


def analyze_attack_paths(db: Session, target: str | None = None, actor: str = "system") -> dict[str, Any]:
    guard = PolicyGuard()
    if target:
        ips = assert_authorized_target(target, db=db)
    else:
        ips = [h.ip for h in db.query(Host).all() if guard.is_authorized(h.ip, db=db)]
    hosts = db.query(Host).filter(Host.ip.in_(ips)).all() if ips else []
    profiles = {host.id: _profile(db, host) for host in hosts}

    adjacency: dict[str, set[str]] = {}
    for edge in db.query(TopologyEdge).all():
        if edge.source_host_id in profiles and edge.target_host_id in profiles:
            adjacency.setdefault(edge.source_host_id, set()).add(edge.target_host_id)
            adjacency.setdefault(edge.target_host_id, set()).add(edge.source_host_id)

    starts = [host_id for host_id, profile in profiles.items() if profile["services"]]
    paths = _paths(adjacency, profiles, starts)
    persisted = [_persist(db, profiles, path) for path in paths]

    return {
        "target": target,
        "hosts_analyzed": len(hosts),
        "edges": sum(len(v) for v in adjacency.values()) // 2,
        "paths_found": len(paths),
        "persisted": [{"id": p.id, "title": p.title, "technique": p.technique, "score": p.evidence.get("path_score")} for p in persisted],
        "not_determined": [] if adjacency else ["aucune relation de topologie enregistrée : lancez une découverte pour cartographier les liens"],
        "note": "Chemins hypothétiques fondés sur des données réelles ; aucune exploitation n'a été tentée.",
        "actor": actor,
    }
