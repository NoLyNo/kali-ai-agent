# PURPLE TEAM

## Objectif
Vérifier si ce que fait le Red Team est réellement **vu et détecté** par le Blue Team, mesurer les écarts et améliorer les détections.

## Validation (`POST /api/v1/purple/evaluate`)
Pour chaque chemin d'attaque (hypothèse Red Team) :
1. Exécution réelle des règles de détection.
2. Recherche des alertes Blue Team postérieures à l'hypothèse sur le même hôte.
3. Résultat : **detected** (au moins une alerte), **missed** (aucune), **not_tested** (hypothèse sans hôte).
4. Association de la technique MITRE ATT&CK (nom et tactique) depuis le catalogue local.

Il ne faut jamais confondre : événement collecté ≠ événement analysé ≠ alerte générée ≠ incident qualifié.

## Métriques (`GET /api/v1/purple/metrics`)
- **Detection Coverage** : détectés / (détectés + manqués), par technique puis global.
- **Detection Gap** : techniques avec au moins une hypothèse manquée.
- **MTTD** : première alerte − création de l'hypothèse (moyenne, échantillons indiqués).
- **MTTR** : passage à `resolved` − création de l'incident (moyenne).
- **False Positive Rate** : élément marqué `false_positive` / total (alertes et findings séparément).
- **Alert Accuracy** : 100 − taux de faux positifs des alertes.

Chaque métrique renvoie sa définition exacte ; les échantillons insuffisants donnent `null`, jamais une valeur inventée.
