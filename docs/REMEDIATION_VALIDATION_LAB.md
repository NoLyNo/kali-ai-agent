# REMEDIATION VALIDATION LAB

> Nouveau sous-système. Il ne prétend jamais qu'une correction est validée sans test réel.

## Objectif
Tester un changement (configuration, règle ACL, correctif) dans un **laboratoire isolé** avant application en production.

## Prérequis stricts (refus explicite sinon)
- `LAB_MODE=true` configuré par un administrateur, avec un réseau de laboratoire déclaré (`LAB_NETWORKS`) distinct de la production.
- Équipements de test dédiés dans le périmètre.
- Approbation humaine pour toute exécution.

Sans ces prérequis : `ToolUnavailable("Validation impossible : aucun laboratoire isolé configuré")` - jamais de faux succès.

## Fonctions
| Contrôle | Méthode |
|---|---|
| Comparaison de configurations | diff unifié entre la config actuelle et la config proposée |
| Vérification syntaxique | par constructeur (Cisco : parseur de blocs ; Linux : `bash -n` si le labo l'autorise) via l'exécuteur |
| Validation des règles | application en labo puis test de connectivité contrôlé |
| Tests de connectivité | sondes TCP/ICMP bornées depuis/vers le labo |
| Détection de régressions | comparaison avant/après des services joignables |
| Analyse des dépendances | services dépendants identifiés dans l'inventaire |
| Vérification du retour arrière | restauration de la config de test et contrôle |

## Modèle proposé
```python
class LabValidation(Base):
    __tablename__ = "lab_validations"
    id, plan_id FK remediation_plans, lab_target, method, tests JSON,
    passed Bool nullable, details JSON, executed_at, executed_by
```
`passed` reste `null` tant qu'aucun test réel n'a été exécuté.

## API
```
POST /api/v1/remediation/{id}/lab-validate   → refuse sans labo configuré
GET  /api/v1/remediation/{id}/lab-results
```

## Sécurité
Exécution uniquement dans le labo déclaré ; aucun accès production ; outils via l'exécuteur contrôlé ; tous les tests bornés et journalisés.

## Tests
Refus sans `LAB_MODE`, refus si cible hors labo, rapport clair, `passed=null` sans exécution.
