# DATABASE DESIGN

SQLAlchemy 2 (typage déclaratif). SQLite WAL par défaut (dev, 8 Go), PostgreSQL via `DATABASE_URL`. **Migrations Alembic obligatoires** pour toute évolution (`migrations/`, `scripts/migrate_db.py`).

## Domaines et tables

| Domaine | Tables |
|---|---|
| Identité | `users` (rôle, actif, MFA), `session_tokens` (jti, expiration, révocation) |
| Périmètre | `authorized_networks` |
| Inventaire | `hosts`, `services`, `topology_edges`, `scan_results` |
| Vulnérabilités | `cves`, `findings` (statut de vérification, preuve, CVSS/EPSS/KEV), `recommendations` |
| Configurations | `config_backups` (chiffré, SHA-256), `config_diffs` (unified diff, anomalies) |
| Supervision | `monitor_samples`, `alerts`, `baselines` |
| SOC | `security_events` (journaux normalisés + ligne brute), `security_incidents` (cycle de vie, chronologie) |
| Red/Purple | `attack_paths` (hypothèse, technique MITRE, détection attendue, résultat purple), `security_campaigns` |
| Agents | `tasks`, `agent_runs`, `task_events` |
| Gouvernance | `approval_requests`, `audit_logs`, `tool_invocations`, `tool_states`, `provider_settings`, `scheduled_jobs` |
| IA/RAG | `knowledge_documents`, `knowledge_chunks` |

## Règles
- Identifiants UUID hex, horodatages UTC (`created_at`/`updated_at`).
- Provenance systématique : chaque résultat réseau garde l'outil, la cible et la preuve.
- Statuts de vulnérabilité honnêtes : `potential`, `unverified`, `confirmed` (preuve obligatoire), `false_positive`.
- Une bannière seule ne confirme jamais une vulnérabilité.
- Migrations : baseline 26 tables puis évolutions autogénérées et revues ; copie de sécurité avant migration (`*.before_migration`).
