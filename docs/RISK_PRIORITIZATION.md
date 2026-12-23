# RISK PRIORITIZATION

## Existant

- `severity_from_cvss()` mappe le CVSS en `critical/high/medium/low/info`.
- Une CVE KEV remonte au minimum en `medium`.
- `Recommendation.priority` : P1–P5 selon la sévérité, KEV force P2 ou mieux.
- L'EPSS est stocké et affiché mais **n'entre pas** encore dans la priorisation.

## Différence entre les scores (rappel explicite)

| Score | Signification | Ne signifie pas |
|---|---|---|
| **CVSS** | gravité intrinsèque théorique de la vulnérabilité | probabilité d'exploitation, ni exposition réelle |
| **EPSS** | probabilité estimée d'exploitation dans les 30 jours | gravité, ni impact |
| **KEV** | exploitation observée dans la nature (CISA) | que l'équipement est affecté |

## Modèle cible : score de priorité justifié (0–100)

```
score = 100 × (
  0.30 × cvss_norm          # gravité
+ 0.25 × epss              # probabilité d'exploitation (0-1)
+ 0.20 × kev_flag          # 1 si KEV
+ 0.15 × exposure          # service accessible : oui 1, filtré 0.5, arrêté 0
+ 0.05 × asset_criticality # équipement critique 1, serveur 0.7, poste 0.4, inconnu 0.3
+ 0.05 × match_confidence  # indice de confiance de la détection
) − pénalités
pénalités = 10 si correctif disponible ? non → 0 (un correctif disponible ne baisse pas le risque)
            10 si mesures compensatoires actives
            10 si statut FALSE_POSITIVE (exclu)
```

Chaque finding renvoie :

```json
{
  "score": 78.4,
  "band": "P1-critical",
  "factors": [
    {"name": "CVSS", "value": 9.8, "weight": 0.30, "contribution": 29.4, "explanation": "gravité très élevée"},
    {"name": "EPSS", "value": 0.62, "weight": 0.25, "contribution": 15.5, "explanation": "probabilité d'exploitation élevée"},
    {"name": "KEV", "value": true, "weight": 0.20, "contribution": 20.0, "explanation": "exploitation observée dans la nature"},
    {"name": "Exposition", "value": "exposed", "weight": 0.15, "contribution": 15.0, "explanation": "service joignable sur le réseau"},
    {"name": "Criticité équipement", "value": 0.7, "weight": 0.05, "contribution": 3.5},
    {"name": "Confiance correspondance", "value": 0.55, "weight": 0.05, "contribution": 2.75}
  ],
  "penalties": [],
  "missing_factors": ["EPSS absent pour CVE-XXXX", "criticité équipement inconnue → 0.3"],
  "explanation": "Priorité P1 : KEV + service exposé + confiance suffisante."
}
```

Règles :
- Les facteurs absents sont signalés (`missing_factors`) et valorisés par un défaut prudemment neutre, jamais inventés.
- Le KEV seul ne suffit pas à confirmer l'affectation : la confiance de correspondance reste un facteur.
- Les bandes : P1 ≥ 75, P2 ≥ 55, P3 ≥ 35, P4 ≥ 15, P5 sinon.

## Exposition réseau
Déduite des services réellement ouverts (`state=open`), de la présence d'un pare-feu/ACL dans la configuration sauvegardée et de la zone (interne/DMZ) si disponible.

## Criticité des équipements
Champ ajouté à `hosts` (par défaut `unknown=0.3`), modifiable par un admin : `low|medium|high|critical`.

## Tests prévus
- Une CVE critique sans EPSS ni KEV obtient un score moindre qu'une CVE moyenne KEV + EPSS élevé.
- Justification présente pour chaque facteur, `missing_factors` non vide quand des données manquent.
- Faux positif exclu de la priorisation.
- Bornes 0–100 garanties.
