# CVE INTELLIGENCE ENGINE

> V2 : complète `CVE_INTELLIGENCE_ARCHITECTURE.md` et `CVE_DATA_SOURCES.md` (déjà livrés). Ne les duplique pas.

## État réel
- Table `cves` (CVSS, EPSS, KEV, CPE, versions affectées, **versions corrigées**, références, source, dates de publication/modification, date de récupération).
- Sources : NVD, CVE.org, OSV, CISA KEV, EPSS, bulletins constructeurs, import hors ligne. État par source (`cve_sources`), cache TTL, erreurs enregistrées, fraîcheur signalée.
- Recherche avancée : identifiant, produit, CPE, gravité, KEV, dates, pagination bornée.
- API : `GET /cves/search`, `GET /cves/{id}`, `GET /cves/sources/status`, `POST /cves/{sync,import}`.

## Compléments V2 demandés

| Besoin | État | Proposition |
|---|---|---|
| Bases de vulnérabilités des distributions Linux | ⚠️ | Nouvelle source `distro` : import JSON validé (Ubuntu/Debian Security Tracker) + note backport existante |
| Historique des modifications d'une CVE | ⚠️ partiel | `last_modified` existe ; ajouter un historique des changements de champs via le journal d'audit (`cve.change`) à la synchronisation |
| Correctifs et mesures d'atténuation par CVE | ⚠️ | `fixed_versions` existe ; ajouter `mitigations` (texte) renseigné par les bulletins |
| Statut d'exploitation connue | ✅ | KEV |
| Gestion des limites API | ✅ | Erreurs par source, pas de boucle infinie |

## Règles
- Une source indisponible n'est **jamais** interprétée comme une absence de vulnérabilité : l'état de la source le dit.
- Une donnée périmée affiche son âge.
- Aucune conclusion sur un équipement depuis la seule CVE : la détection (versions/preuves) est un autre sous-système.

## Modèle de données (inchangé + compléments)
`cves` (+ `mitigations`), `cve_sources` (existant). L'historique détaillé passe par `audit_logs` plutôt qu'une table dédiée (base légère).

## API
Inchangée ; ajout prévu de `POST /cves/sync` avec `feeds: ["distro"]` et `distro_records`.

## Tests
Existants (recherche, fraîcheur, connecteurs simulés) ; à ajouter : import distribution, historique de modification.
