# SECURITY POSTURE MANAGEMENT

> Nouveau sous-système : mesure documentée de la posture, avec couverture explicite.

## Objectif
Mesurer l'évolution de la sécurité en distinguant des indicateurs **séparés**, chacun fondé sur des contrôles réels, avec historique et limites de couverture.

## Indicateurs
| Indicateur | Base de calcul réelle |
|---|---|
| Vulnerability Management Score | findings par gravité/statut, KEV, base CVE fraîche (module risk) |
| Configuration Security Score | constats de configuration (paramètres faibles + durcissement absent) / équipements audités |
| Network Exposure Score | services exposés et gravité par port (agent Pare-feu) |
| Patch Compliance Score | candidats de correctifs corrigés vs identifiés (Patch Management) |
| Access Security Score | MFA des admins, comptes actifs, sessions, RBAC (audit plateforme) |
| Monitoring Coverage Score | sources supervisées, captures, règles de détection actives, fraîcheur des données |

Score global = moyenne pondérée **configurable** :
```json
{"vulnerability": 0.25, "configuration": 0.20, "exposure": 0.20, "patch": 0.15, "access": 0.10, "monitoring": 0.10}
```

## Règles d'honnêteté
- Un indicateur sans données est `null` avec la raison - **jamais 0** (absence de données ≠ absence de risque).
- Chaque score liste : contrôles évalués, non évalués, date de collecte, limites de couverture.
- Historique stocké par snapshot.

## Modèle proposé
```python
class SecurityPostureSnapshot(Base):
    __tablename__ = "security_posture_snapshots"
    id, created_at, global_score nullable, sub_scores JSON, coverage JSON,
    weak_points JSON, priorities JSON, evaluated_by
```

## API
```
POST /api/v1/security-posture/evaluate   → calcule et enregistre un snapshot
GET  /api/v1/security-posture/history    → évolution
GET  /api/v1/security-posture/current    → dernier snapshot + explication
```

## Tests
Sous-score null si données absentes, score global borné, historique croissant, amélioration mesurée après correction (ex. finding passé remediated), aucune conversion d'absence en 0.
