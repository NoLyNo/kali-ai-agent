# CVE DATABASE SCHEMA

Base existante : SQLAlchemy 2 + Alembic (jamais `create_all` seul en production). Réutilisation des tables existantes, ajouts limités au strict nécessaire.

## Existant (réutilisé)

| Table | Champs principaux |
|---|---|
| `cves` | cve_id (PK), description, cvss_score, cvss_vector, epss_score, kev, affected_cpe, affected_versions, reference_urls, source, published, last_modified |
| `findings` | host_id, service_id, cve_id, title, description, severity, cvss, epss, kev, status, detected/affected versions, source, evidence, recommended_fix, verified_by/at |
| `recommendations` | finding_id, title, risk, severity, priority, solution, technical_procedure, impact, rollback, sources, approval_required, approved/by |
| `hosts`, `services` | inventaire (ip, mac, produit, version, bannière, cpe, état) |
| `config_backups`, `config_diffs` | sauvegardes chiffrées, hashes, différentiels |
| `approval_requests` | action_types (restore_config, mission_execution, tool_execution…) |
| `audit_logs`, `tool_invocations` | traçabilité |

## Ajouts proposés

```python
class CVESource(TimestampMixin, Base):
    __tablename__ = "cve_sources"
    id, name (unique), last_sync_at, last_status, last_error, cursor, items_synced, requires_key, enabled

class AssetSoftware(Base):            # inventaire logiciel par asset
    __tablename__ = "asset_software"
    id, host_id FK, name, version, vendor, source, collected_at, evidence JSON
    UniqueConstraint(host_id, name, version)

class RemediationPlan(TimestampMixin, Base):
    __tablename__ = "remediation_plans"
    id, finding_id FK, host_id FK, recommendation_id FK nullable,
    status (draft|pending_approval|approved|rejected|executing|verifying|completed|failed|rolled_back),
    priority, problem, justification, recommended_solution, official_source,
    potential_impact, regression_risk, prerequisites JSON, rollback JSON, validation JSON,
    approval_id FK approval_requests nullable, execution_id nullable, created_by

class RemediationExecution(Base):
    __tablename__ = "remediation_executions"
    id, plan_id FK, tool_execution_id, backup_id FK config_backups nullable,
    started_at, finished_at, status, output_summary, actor

class VerificationResult(Base):
    __tablename__ = "verification_results"
    id, plan_id FK, method, passed Boolean, details JSON, verified_at, verified_by
```

Extensions de colonnes :
- `findings` : statuts ajoutés `accepted_risk`, `remediated` ; `match_confidence` déjà dans evidence (à promouvoir ?) ; `priority_score` et `priority_band`.
- `hosts` : `criticality` (`unknown|low|medium|high|critical`).
- `cves` : `fixed_versions JSON`, `source_fetched_at`.

## Index
`cves(cve_id)` PK, `cves(kev)`, `cves(cvss_score)`, `findings(host_id)`, `findings(cve_id)`, `findings(status)`, `remediation_plans(status)`, `remediation_plans(finding_id)`, `cve_sources(name)` unique.

## Migrations
Une migration Alembic par incrément, avec copie de sécurité préalable (`scripts/migrate_db.py`). Aucune suppression de table existante.
