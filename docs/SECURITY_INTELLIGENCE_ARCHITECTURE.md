# SECURITY INTELLIGENCE ARCHITECTURE

> Phase 0 du plan « Advanced Vulnerability & Security Intelligence Engine » (V2).
> Audit du dépôt réel + conception cible. **Aucune implémentation faite.** À valider avant la Phase 1.

## 1. Audit réel du dépôt (2026-12-23)

Base existante : FastAPI + SQLAlchemy 2 + React/TS, 8 Go, SQLite/PostgreSQL, **41 tables**, **13 migrations Alembic**, **14 agents**, **27 outils** en liste blanche, exécuteur sécurisé, orchestrateur hybride (moteur Python validé, LangGraph validé sur l'hôte), assistant IA (16 intentions, garde-fous, mémoire), moteur CVE (recherche, détection, priorisation, remédiation).

| Sous-système demandé | État réel | Documents |
|---|---|---|
| CVE Intelligence Engine | ✅ livré (sources, recherche, fraîcheur, connecteurs NVD/CVE.org/OSV/KEV/EPSS/bulletins) | `CVE_*` |
| Vulnerability Detection | ✅ livré (CPE/versions, backports, preuves, 6 statuts) | `VULNERABILITY_DETECTION.md` |
| Vulnerability Correlation | ✅ partiel (corrélateur + score multi-facteurs) | `RISK_PRIORITIZATION.md` |
| AI Remediation | ✅ livré (plans sourcés, approbation, exécution vérifiée) | `AI_REMEDIATION_ENGINE.md` |
| False Positive Intelligence | ✅ livré (statuts, confiance, apprentissage, backports) | — |
| SBOM Intelligence | ❌ absent | `SBOM_INTELLIGENCE.md` |
| Attack Surface Management | ⚠️ partiel (inventaire services, agent Pare-feu) | `ATTACK_SURFACE_MANAGEMENT.md` |
| Configuration Security Intelligence | ⚠️ partiel (audit de durcissement, pas de mapping CIS) | phase 5 |
| Attack Path Analysis | ⚠️ partiel (chemins Red Team en hypothèses) | `ATTACK_PATH_ANALYSIS.md` |
| AI Security Architect | ⚠️ partiel (NetworkArchitectAgent : topologie, segmentation) | `AI_SECURITY_ARCHITECT.md` |
| Patch Management | ❌ absent | `PATCH_MANAGEMENT.md` |
| Continuous Monitoring | ⚠️ partiel (planificateur, sources CVE) | phase roadmap |
| Security Posture Management | ❌ absent | `SECURITY_POSTURE_MANAGEMENT.md` |
| Security Knowledge Graph | ❌ absent | `SECURITY_KNOWLEDGE_GRAPH.md` |
| Remediation Validation Lab | ❌ absent (labo isolé requis) | `REMEDIATION_VALIDATION_LAB.md` |

## 2. Architecture cible

```mermaid
flowchart TB
  UI[React Security Intelligence Center] --> API[FastAPI /api/v1]
  API --> ORCH[Central Orchestrator existant]
  API --> SVC[security_intelligence/ service layer]
  ORCH --> AG[Agents existants + nouveaux]
  AG --> SVC
  SVC --> CVE[CVE Intelligence ✅]
  SVC --> DET[Detection ✅]
  SVC --> COR[Correlation / Risk ✅+]
  SVC --> SBOM[SBOM Intelligence 🆕]
  SVC --> ASM[Attack Surface 🆕]
  SVC --> CFG[Configuration Intelligence ⚠→🆕]
  SVC --> PATCH[Patch Management 🆕]
  SVC --> PATH[Attack Path Analysis 🆕]
  SVC --> ARCH[AI Security Architect 🆕]
  SVC --> POST[Security Posture 🆕]
  SVC --> KG[Knowledge Graph 🆕]
  SVC --> REM[Remediation ✅]
  SVC --> LAB[Validation Lab 🆕 refusé sans labo]
  SVC --> DB[(Base existante + nouvelles tables)]
  SVC --> EXEC[Secure Execution Engine existant]
```

## 3. Agents : réutiliser d'abord

| Agent demandé | Existant équivalent | Décision |
|---|---|---|
| CVE Intelligence Agent | VulnerabilityAnalysisAgent | **Réutiliser** (étendre actions) |
| Vulnerability Detection Agent | VulnerabilityAnalysisAgent | **Réutiliser** |
| Risk Correlation Agent | VulnerabilityAnalysisAgent + risk.py | **Réutiliser** |
| Configuration Audit Agent | ConfigurationAuditAgent + FirewallSecurityAgent | **Réutiliser** |
| Security Architect Agent | NetworkArchitectAgent | **Réutiliser** (nouvelle action de comparaison) |
| Remediation Planner Agent | Recommendations + remediation.py | **Réutiliser** |
| SBOM Analysis Agent | — | **Créer** |
| Attack Surface Agent | FirewallSecurityAgent (partiel) | **Créer** (analyse ASM dédiée) |
| Patch Management Agent | — | **Créer** |
| Attack Path Analysis Agent | Red Team paths (partiel) | **Créer** |
| Remediation Validation Agent | — | **Créer** (refuse sans labo) |
| Security Posture Agent | ComplianceAgent (proche) | **Étendre** ComplianceAgent |

## 4. Contrats réutilisés
`BaseAgentContract`, `AgentTask`, `AgentResult`, `AgentMessage` (payload data-only), `Mission`, workflow et `ApprovalRequest` existants. Les nouveaux agents s'enregistrent dans `AUTHORIZED_AGENT_ACTIONS` et le registre lazy.

## 5. Permissions
Modèle existant (RBAC viewer/analyst/operator/admin) + périmètre `AUTHORIZED_NETWORKS` + approbations. Les nouvelles routes suivent les mêmes règles (`read`, `analyze`, `scan`, `monitor`, `backup`, `configure`, `approve`). Aucun agent ne peut élargir ses permissions.

## 6. Arborescence proposée (sans renommer l'existant)

```
backend/security_intelligence/
├── sbom/            parser.py (CycloneDX, SPDX)  analyzer.py
├── attack_surface/  analyzer.py
├── config_intel/    cis_mapping.py  auditor.py
├── patch/           intelligence.py
├── attack_paths/    graph.py  analyzer.py
├── architect/       comparison.py
├── posture/         scoring.py  history.py
├── knowledge_graph/ graph.py  queries.py
├── validation_lab/  validator.py   (refuse sans labo isolé)
└── service.py       façade pour l'API et les agents
backend/api/routers/security_intelligence.py
frontend/src/components/SecurityIntelligence.tsx
configs/cis_rules.yaml
```

## 7. Modèle de données (ajouts)
`SBOM`, `SoftwareComponent`, `AttackSurfaceFinding`, `ConfigurationFinding` (extension de Finding), `SecurityPostureSnapshot`, `GraphNode`, `GraphEdge`, `PatchCandidate`. Réutilisation : `CVE`, `Finding`, `RemediationPlan`, `AttackPath`, `Service`, `Host`, `ConfigBackup`.

## 8. API (résumé)
Voir `SECURITY_INTELLIGENCE_API.md` : `/cve/*` (existant), `/vulnerabilities/*` (existant étendu), `/sbom/*`, `/attack-surface/*`, `/security-posture/*`, `/remediation/*` (existant), `/security-intelligence/*`.

## 9. Ressources (8 Go)
Chargement à la demande, aucun modèle d'embedding permanent, parsing SBOM en streaming borné, graphique en base relationnelle, tâches séquentielles via le Resource Manager, cache TTL existant.

## 10. Risques techniques
Doublons avec le moteur CVE existant (mitigation : extension, pas réécriture), faux positifs (statuts et preuves), SBOM volumineux (taille maximale), graphe trop lourd (relationnel), labo de validation absent (refus explicite), LLM générant des correctifs (jamais de commande non sourcée).

## 11. Critères d'acceptation de la Phase 0
Les 16 documents produits, audit vérifié dans le code, architecture intégrée sans second orchestrateur, plan de développement validé.
