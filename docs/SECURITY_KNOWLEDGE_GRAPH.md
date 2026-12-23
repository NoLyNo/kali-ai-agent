# SECURITY KNOWLEDGE GRAPH

> Nouveau sous-système, implémenté en base relationnelle (aucune base de graphe lourde).

## Objectif
Relier assets, logiciels, versions, CVE, CPE, configurations, incidents, alertes, correctifs, recommandations et mesures de protection pour des recherches relationnelles contextuelles.

## Décision technologique
SQLite/PostgreSQL suffisent (déjà supportés) : deux tables de nœuds/arêtes + index, pas de Neo4j (inutile sur 8 Go et déjà couvert par le relationnel).

## Modèle

```python
class GraphNode(Base):
    __tablename__ = "graph_nodes"
    id, kind  # asset|software|version|cve|cpe|config|incident|alert|patch|recommendation|protection
    ref_id,    # identifiant de l'entité source
    label, data JSON
    UniqueConstraint(kind, ref_id)

class GraphEdge(Base):
    __tablename__ = "graph_edges"
    id, source_id FK, target_id FK, relation
    # affects|exposes|has_version|observed_in|mitigates|recommended_for|connected_to|patches
    weight Float, evidence JSON, created_at
```

## Alimentation
Reconstruction incrémentale depuis : hôtes/services, CVE/findings, configurations/sauvegardes, incidents/alertes, plans de remédiation, MITRE.

## Requêtes proposées
- « Quels assets sont affectés par CVE-X ? » (asset ← has_version ← software ← affects ← cve)
- « Quelles protections couvrent ce finding ? » (finding ← recommended_for ← recommendation → mitigates → protection)
- « Que s'est-il passé sur cet asset ? » (incident/alert observés)
- Recherche de voisinage bornée (profondeur 2-3, limite de nœuds).

## API
```
POST /api/v1/security-intelligence/graph/rebuild
GET  /api/v1/security-intelligence/graph/nodes?kind=cve&q=CVE-2026
GET  /api/v1/security-intelligence/graph/neighbors/{node_id}?depth=2
```

## Limites
Pas d'inférence automatique non prouvée ; les arêtes portent leur preuve ; volume borné.

## Tests
Nœuds dédupliqués (kind, ref_id), arêtes cohérentes, voisinage borné, recherche par type.
