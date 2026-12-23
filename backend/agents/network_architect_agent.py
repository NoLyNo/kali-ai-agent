"""10. Network Architect Agent: topology analysis and segmentation planning."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.database.models import Host, Service, TopologyEdge

ADMIN_PORTS = {22, 23, 80, 443, 161, 445, 3389, 3306, 5432, 8080, 8443}
WEB_PORTS = {80, 443, 8080, 8443}
DATA_PORTS = {1433, 1521, 3306, 5432, 6379, 9200, 27017}
MGMT_PORTS = {22, 23, 161, 3389, 5900}


def _zone_for(ports: set[int]) -> str:
    if ports & DATA_PORTS:
        return "zone-donnees"
    if ports & WEB_PORTS:
        return "zone-dmz-web"
    if ports & MGMT_PORTS:
        return "zone-administration"
    return "zone-serveurs"


class NetworkArchitectAgent(BaseAgent):
    name = "NetworkArchitectAgent"
    actions = ("analyze_topology", "plan_segmentation", "compare_architecture")
    required_permission = "read"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        if message.action == "analyze_topology":
            return self._analyze(db)
        if message.action == "compare_architecture":
            return self._compare(db)
        return self._plan(db)

    def _compare(self, db: Session) -> dict[str, Any]:
        """Current vs recommended architecture, grounded in the real inventory."""
        import ipaddress

        hosts = db.query(Host).all()
        services = db.query(Service).filter(Service.state == "open").all()
        by_host: dict[str, list[Service]] = defaultdict(list)
        for service in services:
            by_host[service.host_id].append(service)

        zones_observed: set[str] = set()
        admin_exposed: list[dict[str, Any]] = []
        public_exposed: list[str] = []
        for host in hosts:
            ports = {s.port for s in by_host.get(host.id, [])}
            zones_observed.add(_zone_for(ports))
            risky = sorted(p for p in ports if p in ADMIN_PORTS)
            if risky:
                admin_exposed.append({"ip": host.ip, "ports": risky})
            try:
                if not ipaddress.ip_address(host.ip).is_private:
                    public_exposed.append(host.ip)
            except ValueError:
                continue

        subnet_prefixes = {h.ip.rsplit(".", 1)[0] for h in hosts if h.ip.count(".") == 3}
        flat = len(subnet_prefixes) <= 1 if hosts else None
        zones_recommended: dict[str, list[str]] = defaultdict(list)
        for host in hosts:
            ports = {s.port for s in by_host.get(host.id, [])}
            zones_recommended[_zone_for(ports)].append(host.ip)

        comparison = [
            {
                "aspect": "Segmentation réseau",
                "current": "réseau plat (même sous-réseau observé)" if flat else f"{len(zones_observed)} zone(s) de rôle observée(s)",
                "recommended": "zones séparées et filtrées (administration, DMZ web, données, serveurs)",
                "benefit": "limite la propagation latérale d'un incident",
                "cost": "plan d'adressage + règles ACL inter-zones",
                "risk": "coupure si une règle est incorrecte",
                "dependency": "inventaire validé",
            },
            {
                "aspect": "Accès d'administration",
                "current": f"{len(admin_exposed)} hôte(s) exposent des ports d'administration" if admin_exposed else "aucun port d'administration exposé observé",
                "recommended": "bastion dédié, SSHv2 uniquement, MFA, aucun Telnet/HTTP en clair",
                "benefit": "réduit la surface d'attaque des interfaces de gestion",
                "cost": "VLAN de management + ACL source restreinte",
                "risk": "perte d'accès si le bastion est mal configuré",
                "dependency": "accès de secours validé",
            },
            {
                "aspect": "Exposition externe",
                "current": f"{len(public_exposed)} hôte(s) à adresse publique" if public_exposed else "aucune adresse publique observée dans l'inventaire",
                "recommended": "DMZ pour les services exposés, bases de données non exposées",
                "benefit": "isole les services accessibles de l'extérieur",
                "cost": "architecture DMZ + règles de flux",
                "risk": "complexité accrue d'exploitation",
                "dependency": "cartographie externe validée",
            },
            {
                "aspect": "Filtrage inter-zones",
                "current": "non prouvé (aucune donnée VLAN/ACL exploitable)",
                "recommended": "matrice de flux explicite (voir règles proposées), deny par défaut",
                "benefit": "contrôle réel des flux entre zones",
                "cost": "maintenance des règles",
                "risk": "règle trop permissive ou trop restrictive",
                "dependency": "inventaire des flux applicatifs",
            },
        ]

        return {
            "current": {
                "hosts": len(hosts),
                "services": len(services),
                "zones_observed": sorted(zones_observed) if hosts else [],
                "same_subnet": flat,
                "admin_ports_exposed": admin_exposed[:20],
                "public_hosts": public_exposed[:20],
                "inter_vlan_filtering": "non prouvé",
            },
            "recommended": {
                "zones": {zone: members for zone, members in zones_recommended.items()},
                "rules": [
                    {"from": "zone-dmz-web", "to": "zone-donnees", "allow": "services applicatifs uniquement", "deny": "tout le reste"},
                    {"from": "zone-administration", "to": "*", "allow": "SSH/HTTPS d'administration", "deny": "Telnet, SMB direct"},
                    {"from": "zone-donnees", "to": "zone-dmz-web", "allow": "réponses établies", "deny": "initiation"},
                ],
                "zero_trust_principles": ["moindre privilège", "vérification explicite", "supposer la compromission"],
                "admin_access": "bastion SSHv2 + MFA, aucun Telnet/HTTP en clair",
                "dmz": "services web en DMZ, bases en zone données, sauvegardes hors ligne",
            },
            "comparison": comparison,
            "roadmap_steps": [
                "1. Valider l'inventaire et les flux applicatifs.",
                "2. Définir le plan d'adressage par zone.",
                "3. Tester les règles ACL en laboratoire isolé (validation labo).",
                "4. Appliquer par fenêtre approuvée avec sauvegarde et retour arrière.",
                "5. Vérifier après changement (scan + diff de configuration).",
            ],
            "evidence_basis": "Tables hosts/services/topology_edges/config_backups réellement enregistrées.",
            "note": "Recommandations basées sur les données observées ; aucune modification n'a été appliquée.",
        }

    def _analyze(self, db: Session) -> dict[str, Any]:
        hosts = db.query(Host).all()
        services = db.query(Service).filter(Service.state == "open").all()
        by_host: dict[str, list[Service]] = defaultdict(list)
        for svc in services:
            by_host[svc.host_id].append(svc)
        exposed = []
        for host in hosts:
            risky = sorted({s.port for s in by_host.get(host.id, []) if s.port in ADMIN_PORTS})
            if risky:
                exposed.append({"ip": host.ip, "ports": risky})
        edges = db.query(TopologyEdge).count()
        subnet_prefixes = {h.ip.rsplit(".", 1)[0] for h in hosts if h.ip.count(".") == 3}
        flat = len(subnet_prefixes) <= 1 if hosts else None
        findings: list[str] = []
        if not hosts:
            findings.append("Aucun hôte découvert : l'analyse ne peut pas conclure, relancez une découverte autorisée.")
        if flat:
            findings.append("Réseau plat détecté : tous les hôtes observés partagent le même /24, aucun cloisonnement n'est prouvé.")
        if exposed:
            findings.append(f"{len(exposed)} hôte(s) exposent des ports d'administration (SSH, web, SMB, RDP, bases…).")
        if len(hosts) > 0 and edges == 0:
            findings.append("Aucune relation de topologie enregistrée : la cartographie est incomplète (découverte partielle).")
        recommendations = []
        if exposed:
            recommendations.append("Restreindre les ports d'administration à un réseau de management dédié (ACL/VLAN).")
        if flat:
            recommendations.append("Segmenter en VLAN par rôle (administration, DMZ, données) et filtrer les flux inter-zones.")
        if edges == 0:
            recommendations.append("Compléter la découverte (ARP/Nmap) pour obtenir des liens avant de conclure sur l'architecture.")
        return {
            "hosts": len(hosts),
            "services": len(services),
            "topology_edges": edges,
            "same_subnet": flat,
            "exposed_hosts": exposed[:20],
            "findings": findings,
            "recommendations": recommendations,
            "evidence_basis": "Tables hosts/services/topology_edges réellement enregistrées.",
        }

    def _plan(self, db: Session) -> dict[str, Any]:
        hosts = db.query(Host).all()
        services = db.query(Service).filter(Service.state == "open").all()
        by_host: dict[str, list[Service]] = defaultdict(list)
        for svc in services:
            by_host[svc.host_id].append(svc)
        zones: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for host in hosts:
            ports = {s.port for s in by_host.get(host.id, [])}
            zones[_zone_for(ports)].append({"ip": host.ip, "ports": sorted(ports)})
        matrix = [
            {"from": "zone-dmz-web", "to": "zone-donnees", "allow": "services applicatifs uniquement", "deny": "tout le reste"},
            {"from": "zone-administration", "to": "*", "allow": "SSH/HTTPS d'administration", "deny": "Telnet, SMB direct"},
            {"from": "zone-donnees", "to": "zone-dmz-web", "allow": "réponses établies", "deny": "initiation"},
        ]
        return {
            "zones": {zone: members for zone, members in zones.items()},
            "inter_zone_rules": matrix,
            "note": "Proposition déterministe basée sur les ports réellement observés ; à valider par un humain avant application.",
        }
