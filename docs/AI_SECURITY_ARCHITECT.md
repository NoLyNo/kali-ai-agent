# AI SECURITY ARCHITECT

> Partiel : `NetworkArchitectAgent` fournit déjà `analyze_topology` et `plan_segmentation`. Ce document décrit l'extension « comparaison d'architectures ».

## Objectif
Analyser l'infrastructure réelle et produire une comparaison **ARCHITECTURE ACTUELLE vs ARCHITECTURE RECOMMANDÉE**, avec avantages, coûts techniques, risques et dépendances.

## Entrées réelles
Hôtes, services ouverts, relations de topologie, configurations sauvegardées (VLAN/ACL/pare-feu), findings, incidents.

## Nouvelle action d'agent proposée
`NetworkArchitectAgent.compare_architecture` (enregistrée dans la liste blanche de l'orchestrateur).

Sortie structurée :
```json
{
  "current": {
    "hosts": 5,
    "zones_observed": ["flat-192.168.1.0/24"],
    "admin_ports_exposed": [{"ip": "192.168.1.10", "ports": [22, 3389]}],
    "inter_vlan_filtering": "non prouvé",
    "externally_exposed": []
  },
  "recommended": {
    "zones": {"administration": ["..."], "dmz-web": ["..."], "donnees": ["..."]},
    "rules": [{"from": "dmz-web", "to": "donnees", "allow": "applicatif uniquement", "deny": "le reste"}],
    "zero_trust_principles": ["moindre privilège", "vérification explicite", "supposer la compromission"],
    "admin_access": "bastion SSHv2 + MFA, aucun Telnet",
    "dmz": "web en DMZ, bases en zone données, sauvegardes hors ligne"
  },
  "comparison": [
    {"aspect": "Segmentation", "current": "réseau plat", "recommended": "3 zones filtrées", "benefit": "limite la propagation", "cost": "règles ACL + plan d'adressage", "risk": "coupure si règle incorrecte", "dependency": "inventaire validé"}
  ],
  "roadmap_steps": ["1. inventorier", "2. définir les zones", "3. tester en labo", "4. appliquer par fenêtre approuvée"],
  "evidence_basis": "Tables hosts/services/topology_edges/config_backups réelles."
}
```

## Règles
- Chaque recommandation cite les données réelles qui la motivent ; une zone sans équipement n'est pas inventée.
- Aucune application automatique : les changements passent par les flux approuvés (sauvegarde, approbation, rollback).
- Distingue explicitement « observé » et « recommandé ».

## API
`POST /api/v1/security-intelligence/architecture/compare` (délègue à l'agent via l'orchestrateur).

## Tests
Réseau plat → recommandation de segmentation ; comparaison structurée avec toutes les clés ; aucune zone inventée ; pas de modification appliquée.
