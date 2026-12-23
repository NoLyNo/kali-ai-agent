# PATCH MANAGEMENT

> Nouveau sous-système. Aucune installation de correctif n'est automatisée.

## Objectif
Identifier les mises à jour manquantes pour les équipements autorisés, préparer un ordre de correction avec fenêtre de maintenance, sauvegarde et retour arrière, puis vérifier l'installation.

## Sources réelles
- `services` (versions détectées), `cves.fixed_versions` (versions corrigées connues), bulletins constructeurs importés.
- `config_backups` (sauvegarde préalable obligatoire).
- `findings` (vulnérabilités associées).

## Modèle proposé
```python
class PatchCandidate(TimestampMixin, Base):
    __tablename__ = "patch_candidates"
    id, host_id FK, service_id FK nullable, product, current_version, fixed_version,
    cve_ids JSON, source (nvd|vendor|cve_org), risk_level, upgrade_risk
    # ("low"|"medium"|"high"), dependencies JSON, status
    # ("identified"|"planned"|"approved"|"applied"|"verified"|"rejected"), notes
```

## Fonctions
1. **Identifier** : version détectée < version corrigée (comparaison numérique documentée, backports signalés).
2. **Ordre de correction** : tri par score de risque (module `risk.py` existant) puis par dépendance (service exposé avant service interne).
3. **Fenêtre de maintenance** : champ planifié (date), approbation humaine obligatoire.
4. **Sauvegarde** : la dernière configuration valide (`config_backups`) est référencée avant toute action.
5. **Retour arrière** : procédure issue du plan de remédiation (`remediation_plans.rollback_procedure`).
6. **Vérification** : après application humaine, re-probe du service + version (si bannière) → statut `verified` ou `failed`.

## Ce qui n'est jamais fait
- Télécharger ou installer un correctif automatiquement.
- Utiliser une source non vérifiée.
- Marquer `applied` sans preuve d'exécution humaine.

## API
```
GET  /api/v1/patches               liste des candidats
POST /api/v1/patches/identify      {target?} → recalcul
POST /api/v1/patches/{id}/plan     → crée un RemediationPlan lié (approbation existante)
POST /api/v1/patches/{id}/verify   → contrôle post-correctif
```

## Tests
Version vulnérable détectée, version corrigée → non candidat, backport → note, risque de mise à jour évalué, approbation requise avant `planned`, vérification honnête.
