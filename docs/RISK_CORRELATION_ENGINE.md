# RISK CORRELATION ENGINE

> Complète `RISK_PRIORITIZATION.md` (score multi-facteurs déjà livré) : ce document ajoute les entrées de corrélation et la propagation par chemin de risque.

## État réel
- `risk.py` : score justifié = CVSS 30 % + EPSS 25 % + KEV 20 % + exposition 15 % + criticité 5 % + confiance 5 %, pénalités, bandes P1-P5, données manquantes listées, faux positifs exclus.
- `correlator.py` : service ↔ CVE, apprentissage des décisions analyste, backports, preuves structurées.

## Entrées de corrélation demandées

| Entrée | État | Ajout proposé |
|---|---|---|
| CVE | ✅ | — |
| CVSS / EPSS / KEV | ✅ | — |
| Asset inventory | ✅ | criticité des hôtes |
| Configuration | ⚠️ | pénalité si durcissement absent détecté pour le service |
| Exposition réseau | ✅ | service ouvert/fermé |
| Criticité métier | ✅ | `hosts.criticality` |
| Historique des incidents | ❌ | bonus de contexte : hôte déjà impliqué dans un incident → facteur explicatif (pas une preuve) |
| Alertes de sécurité | ⚠️ | alerte ouverte liée à l'hôte → contexte |
| Disponibilité des correctifs | ⚠️ | `fixed_versions` connu → affiché |

## Enrichissement proposé (facteurs contextuels, explicables)
Ajout de deux modificateurs explicites, sans changer le socle :
- **+5 max** si l'hôte a des incidents ouverts (contexte opérationnel, raison affichée) ;
- **+3 max** si une alerte ouverte cible le même service.
Chaque modificateur est listé comme un facteur avec sa justification - jamais caché.

## Propagation par chemin
Le score d'un chemin d'attaque (`ATTACK_PATH_ANALYSIS.md`) agrège les scores des findings traversés : un chemin critique est affiché avec chaque étape et sa contribution.

## Sortie
Risk Score, Risk Explanation, Priority, Affected Assets, Evidence, Recommended Action - déjà présents dans `prioritized` ; le champ `affected_assets` sera ajouté au retour.

## Tests
Facteur contexte présent/absent, explication toujours présente, bornage 0-100 conservé.
