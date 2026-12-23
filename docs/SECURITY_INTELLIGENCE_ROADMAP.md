# SECURITY INTELLIGENCE ROADMAP

Plan V2 en 16 phases. Chaque phase doit laisser la suite de tests verte (Windows + Kali) et être documentée dans `PROJECT_STATUS.md`.

| Phase | Contenu | Réutilise | Critères d'acceptation |
|---|---|---|---|
| **0** | Audit et conception (16 documents) | tout l'existant | Validé par vous |
| **1** | CVE Intelligence Engine (compléments : source distributions, mitigations, historique) | module CVE livré | Non-régression + import distribution testé |
| **2** | Vulnerability Detection (SBOM + versions + preuves) | correlator, evidence | Une correspondance approximative reste non confirmée |
| **3** | Risk Correlation (facteurs contextuels) | risk.py | Facteurs expliqués, borné 0-100 |
| **4** | AI Remediation (classification des recommandations) | remediation.py | 6 catégories affichées, actions distinguées |
| **5** | Configuration Security Intelligence (mapping CIS) | audit_config_security | Règle → risque → config observée → config sûre → vérification |
| **6** | Patch Management | fixed_versions, plans | Aucune installation automatique, approbation obligatoire |
| **7** | Attack Surface Management | services, agent Pare-feu | Exposition non nécessaire identifiée, propositions only |
| **8** | SBOM Intelligence | OSV | Import CycloneDX/SPDX, composants vulnérables corrélés |
| **9** | Security Posture Management | risk, audit plateforme | `null` si absent, historique, amélioration mesurable |
| **10** | Attack Path Analysis | AttackPath, topologie | Chemins hypothétiques avec preuves, pas de compromission affirmée |
| **11** | AI Security Architect | NetworkArchitectAgent | Comparaison actuel/recommandé complète |
| **12** | Security Knowledge Graph | base relationnelle | Nœuds dédupliqués, voisinage borné |
| **13** | Remediation Validation Lab | plans, exécuteur | Refus explicite sans labo, jamais de faux succès |
| **14** | Interface Security Intelligence Center (14 sections) | Vulnerabilities.tsx | Données réelles uniquement, états vides honnêtes |
| **15** | Tests, optimisation, validation de sécurité | suite existante | Suite complète verte, audit plateforme sans critique |

## Tests obligatoires (mapping du prompt)
connectivité des sources (simulée, jamais réelle en test) · parsing CVE · CPE matching · version matching · backports Linux · scoring · EPSS · KEV · faux positifs · import SBOM · audit de configuration · chemins d'attaque · génération de recommandations · permissions · workflow d'approbation · vérification de remédiation · intégrité DB (migrations) · sécurité API (abuse tests) · consommation mémoire (Resource Manager).

Les jeux de données de test restent explicitement fictifs (`CVE-2099-*`, `RAGTEST`, ports de test) et ne sont jamais présentés comme des détections réelles.

## Premier incrément recommandé
**Phase 8 (SBOM)** : sous-système totalement nouveau, isolé, testable sans réseau, valeur immédiate. Puis Phase 9 (Posture) qui agrège l'existant, puis ASM et chemins.
