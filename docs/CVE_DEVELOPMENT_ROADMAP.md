# CVE DEVELOPMENT ROADMAP

Chaque phase doit laisser la suite de tests verte (Windows + Kali) et être documentée dans `PROJECT_STATUS.md`.

## État au 2026-12-23

Phases **1 à 6 livrées et testées** sur Windows et Kali Linux :
1. Socle sources + recherche CVE avancée (`/cves/search`, `/cves/{id}`, `/cves/sources/status`).
2. Détection : statuts `accepted_risk`/`remediated`, preuves structurées, backports, `POST /vulnerabilities/scan`, `GET /vulnerabilities/summary`.
3. Priorisation multi-facteurs justifiée (`GET /vulnerabilities/prioritized`, criticité des hôtes).
4. Remédiation : plans sourcés, approbation humaine, exécution contrôlée + vérification TCP réelle, historique.
5. Interface CVE à 6 onglets (CVE Intelligence, Vulnerability Management, Risk Prioritization, AI Recommendations, Remediation Center, Reports).
6. Connecteurs CVE.org, OSV et bulletins constructeurs avec état par source, cache, erreurs enregistrées.

Phase 7 (clôture) : couverte par les tests continus (168 tests backend, 9 frontend, tsc) et la documentation.

| Phase | Contenu | Critères d'acceptation |
|---|---|---|
| **0** | Audit et conception (les 9 documents) | Validé par vous |
| **1** | Socle : table `cve_sources`, cache, statut des sources, endpoints `/cves/search`, `/cves/{id}`, `/cves/sources/status` | Recherche par id/produit/CPE/gravité/KEV/dates testée ; source périmée signalée ; import NVD/KEV/EPSS inchangé (non-régression) |
| **2** | Détection : statuts `accepted_risk`/`remediated`, preuves structurées, notes backports, `AssetSoftware`, `POST /vulnerabilities/scan`, `/summary` | Une bannière seule reste POTENTIAL ; backport jamais CONFIRMED sans preuve ; refus hors périmètre |
| **3** | Priorisation multi-facteurs (`risk.py`) avec justification | Facteurs détaillés, valeurs manquantes signalées, bornes 0-100, KEV+EPSS+exposition > CVSS seul |
| **4** | Remédiation IA : plan sourcé, `RemediationPlan`/`Approval`/`Execution`/`Verification`, endpoints `/remediation/*` | Aucune commande non sourcée ; approbation humaine obligatoire ; sauvegarde préalable ; vérification post-correction |
| **5** | Interface : sections CVE Intelligence, Vulnerability Management, Risk Prioritization, AI Recommendations, Remediation Center, Reports | Pages réelles alimentées par l'API, états vides honnêtes, CSV/JSON/PDF si outil disponible |
| **6** | Connecteurs supplémentaires (CVE.org, OSV, bulletins constructeurs) avec pagination/cache | Erreurs et quotas gérés, aucune donnée ancienne présentée comme actuelle |
| **7** | Tests complets, sécurité, performance, documentation finale | Suite complète verte, audit plateforme sans critique, docs à jour |

## Premier incrément recommandé (Phase 1)
1. Migration `cve_sources` + champs `fixed_versions`, `source_fetched_at`.
2. `sources/base.py` + `status()` + cache mémoire borné.
3. `search.py` + endpoints.
4. Tests : filtres combinés, pagination, statut de source périmé, non-régression des 147 tests existants.

## Ce qui ne sera PAS fait
- Aucun exploit, aucune validation intrusive sans laboratoire approuvé.
- Aucune correction appliquée automatiquement.
- Aucune commande générée librement par un LLM.
