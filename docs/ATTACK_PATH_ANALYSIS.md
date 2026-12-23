# ATTACK PATH ANALYSIS

> Partiel dans le dépôt : `attack_paths` (hypothèses Red Team), `topology_edges`, findings, services. Ce document décrit le moteur d'analyse de chemins de risque dédié.

## Objectif
Relier topologie, inventaire, vulnérabilités, permissions et segmentation pour identifier des chemins de propagation plausibles et prioriser les mesures de réduction. **Un chemin est une hypothèse, jamais une compromission prouvée.**

## Entrées réelles
- `topology_edges` (relations entre hôtes), `hosts`, `services`.
- `findings` (gravité, statut, confiance).
- `attack_paths` existants (hypothèses Red Team avec technique MITRE).
- Configurations sauvegardées (zones/VLAN/ACL) si disponibles.
- Incidents (`security_incidents`) pour pondérer les hosts déjà touchés.

## Modèle de graphe (relationnel, léger)
```python
class GraphNode(Base):
    __tablename__ = "graph_nodes"
    id, kind ("host"|"service"|"cve"|"software"|"incident"|"config"), ref_id, label, data JSON

class GraphEdge(Base):
    __tablename__ = "graph_edges"
    id, source_id FK graph_nodes, target_id FK graph_nodes, relation
    # ("exposes"|"depends_on"|"affected_by"|"connected_to"|"observed_in"), weight, evidence JSON
```
Le graphe est reconstruit à la demande depuis les tables réelles (pas de stockage parallèle inutile).

## Analyse (`attack_paths/analyzer.py`)
```mermaid
flowchart LR
  A[Hôte exposé] -->|service ouvert| B[Service vulnérable]
  B -->|CVE corrélée| C[Finding]
  C -->|même zone| D[Hôte voisin]
  D -->|administration exposée| E[Ressource sensible]
```

Algorithmes :
- Départ : hôtes exposés (services ouverts sans filtre) ou portant des findings `confirmed`.
- Parcours borné (profondeur ≤ 4, max 200 nœuds) avec score de chemin :
  `score = moyenne(findings CVSS) × exposition × confiance × (1 - segmentation)`.
- Arrêt sur ressource sensible (admin, base de données, contrôleur de domaine) si identifiée.

Chaque chemin renvoyé :
- point de départ, équipements intermédiaires, ressource sensible ;
- vulnérabilités associées (ids de findings) ;
- **hypothèses** explicites, preuves disponibles, impact potentiel, mesures de réduction ;
- `hypothesis=true` toujours.

## API
```
POST /api/v1/attack-paths/analyze   {target?}
GET  /api/v1/attack-paths           liste (réutilise le modèle existant enrichi)
GET  /api/v1/attack-paths/{id}      détail + étapes + preuves
```

## Sécurité
Aucune tentative d'exploitation ; analyse statique des données collectées ; périmètre respecté ; chemins marqués hypothétiques.

## Tests
Chemin élémentaire détecté sur deux hôtes reliés avec un service vulnérable, hôte non relié non inclus, score borné, marquage hypothèse, graphe relationnel cohérent.
