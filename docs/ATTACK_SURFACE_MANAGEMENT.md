# ATTACK SURFACE MANAGEMENT

> Partiel dans le dépôt : inventaire `hosts/services`, agent Pare-feu (`analyze_exposure`, `audit_saved_config`), périmètre autorisé. Ce document formalise le sous-système dédié.

## Objectif
Identifier ce qui est réellement exposé (ports, services, interfaces d'administration, services inutiles, exposition inter-VLAN/Internet) et proposer des réductions d'exposition - uniquement dans le périmètre autorisé.

## Sources réelles
- `services` (ports ouverts, produits, versions, bannières) issus de scans autorisés.
- `hosts` (interfaces, criticité) et `topology_edges`.
- `config_backups` (ACL, règles pare-feu, VLAN) via l'audit de configuration existant.
- Alertes et findings corrélés.

## Modèle proposé
```python
class AttackSurfaceFinding(TimestampMixin, Base):
    __tablename__ = "attack_surface_findings"
    id, host_id FK, kind  # management_interface|unnecessary_service|internet_exposed|inter_vlan|weak_admin
    port nullable, protocol, severity, evidence JSON, recommendation TEXT,
    status  # open|mitigated|accepted_risk|false_positive
```

## Analyse (`attack_surface/analyzer.py`)
| Contrôle | Règle déterministe |
|---|---|
| Interfaces d'administration exposées | ports 22/23/80/443/161/3389/5900 ouverts sur un hôte non dédié à l'administration |
| Services inutiles | service ouvert sans finding CVE et hors liste métier (ex. telnet 23, ftp 21, SMB 445 sur serveur non Windows) |
| Exposition externe | service joignable depuis une zone externe (si topologie/DMZ renseignée) |
| Exposition inter-VLAN | absence de filtre identifiée dans les ACL sauvegardées entre zones |
| Interface de gestion faible | HTTP en clair, Telnet, SNMP v1/v2c détectés dans les configurations |

Chaque constat porte : règle, équipement, port, preuve (configuration/service réel), gravité, recommandation.

## Propositions de réduction
Restriction d'accès (ACL/allow-list), segmentation, filtrage inter-VLAN, fermeture de services inutiles, renforcement des interfaces d'administration (SSHv2, HTTPS, SNMPv3). Toute application = changement de configuration → approbation humaine + sauvegarde + rollback (flux déjà existant).

## API
```
GET  /api/v1/attack-surface/assets     inventaire exposé (hôtes + services + zone)
POST /api/v1/attack-surface/analyze    {target?} → constats enregistrés
GET  /api/v1/attack-surface/findings   liste filtrable
```

## Sécurité
Découverte uniquement dans `AUTHORIZED_NETWORKS` ; aucune modification automatique ; constats = observations, pas des compromissions.

## Tests
Service d'administration exposé détecté, service inutile détecté, hôte hors périmètre refusé, statut corrigé après mitigation manuelle, RBAC.
