# AI REMEDIATION ENGINE

## Existant

- `recommendations/engine.py` : génère pour chaque finding non faux positif une `Recommendation` (priorité, risque, solution, procédure technique, impact potentiel, procédure de retour arrière, sources, approbation requise).
- `approve_recommendation()` + `POST /recommendations/{id}/approve` (audité).
- Restauration de configuration : demande d'approbation → fichier vérifié (SHA-256) préparé → application manuelle (aucune écriture distante automatique).
- Assistant IA : peut expliquer, résumer, et proposer un plan (format `action_plan`) sans exécuter.
- Exécuteur sécurisé : seule voie d'exécution d'outils.

## Écarts

| Besoin | État |
|---|---|
| Plan de remédiation persistant (id, statut, approbation, exécution, vérification) | ❌ |
| Lien plan ↔ recommandation ↔ finding ↔ équipement | ❌ partiel |
| Vérification après correction (re-scan ciblé, statut `REMEDIATED`) | ❌ à structurer |
| Exécution contrôlée avec sauvegarde préalable | ✅ partiel (restauration de config) |
| Correctifs officiels sourcés | ❌ à structurer |

## Architecture proposée

```mermaid
flowchart TD
  F[Finding validé] --> R[Risk Assessment]
  R --> REC[Recommandation IA<br/>source officielle obligatoire]
  REC --> PLAN[RemediationPlan<br/>draft]
  PLAN --> AP{Approbation humaine}
  AP -->|refusée| CLOSED[Plan rejeté]
  AP -->|approuvée| EX[Exécution contrôlée<br/>via Secure Execution Engine]
  EX --> BK[Sauvegarde préalable]
  EX --> VER[Vérification après correction]
  VER -->|ok| REM[Finding REMEDIATED]
  VER -->|échec| RB[Retour arrière / plan rouvert]
```

## Contenu obligatoire d'un plan

```json
{
  "finding_id": "...",
  "host_id": "...",
  "priority": "P1",
  "problem": "description factuelle du problème",
  "justification": "pourquoi cette priorité (facteurs du score)",
  "recommended_solution": "mise à jour / configuration / restriction",
  "official_source": "URL ou bulletin constructeur (obligatoire pour une commande)",
  "potential_impact": "indisponibilité, redémarrage...",
  "regression_risk": "low|medium|high + explication",
  "prerequisites": ["accès SSH clé", "fenêtre de maintenance"],
  "rollback_procedure": "restauration de la sauvegarde vérifiée",
  "validation_method": "re-scan du port, version attendue, test de service",
  "commands_verified": false
}
```

Règles strictes :
1. **Aucune commande inventée.** Si le correctif n'est pas sourcé par une documentation officielle, le plan contient une instruction de vérification, pas une commande.
2. Aucune application automatique : approbation humaine obligatoire.
3. Sauvegarde avant toute modification (config chiffrée + hash).
4. Exécution uniquement via l'exécuteur contrôlé (liste blanche, périmètre, limites).
5. Journalisation complète et retour arrière documenté.
6. L'IA peut préparer et expliquer, jamais exécuter ni modifier les permissions.

## Réutilisation de l'existant
`Recommendation` reste la recommandation ; `RemediationPlan` la référence et porte le cycle de vie ; `ApprovalRequest` sert à l'approbation ; `ConfigBackup`/`ConfigDiff` à la sauvegarde et au rollback ; `Finding.status = REMEDIATED` après vérification positive.

---

## V2 - classification et niveaux d''action

Chaque recommandation est classée explicitement parmi :
1. Correctif officiel
2. Mise à jour
3. Modification de configuration
4. Mesure compensatoire
5. Restriction d''exposition
6. Surveillance renforcée

Et chaque élément restitue son niveau réel :
- `recommandation_generee` (IA),
- `plan_approuve` (humain),
- `action_executee` (via l''exécuteur),
- `action_verifiee` (vérification réelle enregistrée).

La validation préalable en laboratoire isolé est décrite dans `REMEDIATION_VALIDATION_LAB.md` : refus explicite tant qu''aucun laboratoire n''est configuré.
