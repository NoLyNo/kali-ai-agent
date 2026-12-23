# SECURITY INTELLIGENCE API

Conventions existantes : `/api/v1`, Bearer JWT, RBAC, erreurs uniformes, OpenAPI `/docs`, pagination bornée.

## Existant (opérationnel, vérifié)
| Méthode | Chemin |
|---|---|
| GET | `/cves`, `/cves/search`, `/cves/{cve_id}`, `/cves/sources/status` |
| POST | `/cves/import`, `/cves/sync` |
| GET | `/vulnerabilities`, `/vulnerabilities/{id}/history`, `/vulnerabilities/summary`, `/vulnerabilities/prioritized` |
| PATCH | `/vulnerabilities/{id}/status` |
| POST | `/vulnerabilities/correlate`, `/vulnerabilities/scan` |
| GET | `/mitre/techniques`, `/recommendations` |
| POST | `/recommendations/{id}/approve` |
| GET/POST | `/backups[...]`, `/approvals[...]`, `/remediation/plans`, `/remediation/plan`, `/remediation/{id}/approve|execute|verify` |
| GET/POST | `/platform/security-audit`, `/redteam/run`, `/purple/evaluate`, `/purple/metrics` |

## À ajouter (plan V2)
| Méthode | Chemin | Sous-système | Permission |
|---|---|---|---|
| POST | `/sbom/import` | SBOM | analyze |
| GET | `/sbom`, `/sbom/{id}` | SBOM | read |
| POST | `/sbom/{id}/analyze` | SBOM | analyze |
| GET | `/attack-surface/assets` | ASM | read |
| POST | `/attack-surface/analyze` | ASM | scan |
| GET | `/attack-surface/findings` | ASM | read |
| POST | `/attack-paths/analyze` | Chemins | scan |
| GET | `/attack-paths`, `/attack-paths/{id}` | Chemins | read |
| POST | `/security-intelligence/architecture/compare` | Architecte | analyze |
| GET | `/patches` | Patch | read |
| POST | `/patches/identify`, `/patches/{id}/plan`, `/patches/{id}/verify` | Patch | analyze / approve / backup |
| POST | `/security-posture/evaluate` | Posture | analyze |
| GET | `/security-posture/current`, `/security-posture/history` | Posture | read |
| POST | `/security-intelligence/graph/rebuild` | Graphe | configure |
| GET | `/security-intelligence/graph/nodes`, `/graph/neighbors/{id}` | Graphe | read |
| POST | `/remediation/{id}/lab-validate` | Labo | approve |
| GET | `/remediation/{id}/lab-results` | Labo | read |

## Règles
- Routes statiques déclarées avant `{id}`.
- Toute mutation est auditée ; aucune réponse ne contient de secret.
- Les endpoints d'action longue retournent un statut suivi par le runner (pas de blocage prolongé).
- Les refus (périmètre, permission, labo absent, approbation manquante) sont explicites et testés.

## Temps réel
WebSocket existant `/ws/events` (sous-protocole Bearer) pour les événements de mission et d'assistant ; aucun nouveau canal nécessaire.
