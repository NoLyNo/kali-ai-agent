# SBOM INTELLIGENCE

> Nouveau sous-système (aucun équivalent dans le dépôt).

## Objectif
Importer des SBOM (CycloneDX, SPDX), comprendre les composants logiciels d'un asset, détecter les bibliothèques vulnérables ou obsolètes et produire des rapports de risque logiciel.

## Formats supportés
- **CycloneDX** JSON (1.4/1.5/1.6) : `components[]` (name, version, purl, cpe, supplier, licenses, dependencies).
- **SPDX** JSON (2.3) : `packages[]` (name, versionInfo, externalRefs → purl/cpe), `relationships[]`.
- Entrée : fichier JSON texte uniquement, **5 Mo max**, validé, ou JSON collé via l'API.
- Refus explicite des formats binaires/compressés non supportés.

## Modèle de données proposé

```python
class SBOM(TimestampMixin, Base):
    __tablename__ = "sboms"
    id, host_id FK nullable, name, format ("cyclonedx"|"spdx"), spec_version,
    source (upload:file.json), components_count, imported_by

class SoftwareComponent(TimestampMixin, Base):
    __tablename__ = "software_components"
    id, sbom_id FK, name, version, supplier, purl, cpe, license,
    # relations entre composants
    depends_on JSON, component_type, release_date nullable

class SBOMFinding(Base):
    __tablename__ = "sbom_findings"
    id, sbom_id FK, component_id FK, cve_id nullable, kind
    # ("vulnerable"|"outdated"|"abandoned"|"license_risk"), severity, details JSON, created_at
```

Relations : `Host 1─N SBOM 1─N SoftwareComponent N─N CVE` (via `SBOMFinding`).

## Analyse
1. Correspondance composant → CVE :
   - par CPE si présent (mécanisme existant `_version_matches`),
   - sinon par purl/écosystème → OSV (`sync_osv` existant),
   - jamais de confirmation sur le nom seul.
2. Obsolescence : comparaison avec la dernière version connue (si une source la fournit ; sinon « inconnu », pas d'invention).
3. Dépendances abandonnées : signalées seulement si une donnée objective l'indique (ex. dernier bulletin OSV ancien) ; sinon « non déterminé ».
4. Rapport : composants vulnérables, composants obsolètes, chemins de dépendance, licences signalées.

## API
```
POST /api/v1/sbom/import          (multipart file ou JSON)   permission analyze
GET  /api/v1/sbom                liste
GET  /api/v1/sbom/{id}           détail + composants + findings
POST /api/v1/sbom/{id}/analyze   relance l'analyse CVE/OSV
```

## 8 Go
Parsing JSON borné en taille, insertion par lots, aucun stockage brut du fichier (seuls les composants normalisés), analyse à la demande.

## Sécurité
Contenu traité comme données non fiables (jamais d'instructions), champs tronqués, license/purl validés, aucun fichier écrit sur disque.

## Tests prévus
CycloneDX minimal, SPDX minimal, format invalide refusé, composant vulnérable détecté via CPE, composant sans version → non confirmé, RBAC.
