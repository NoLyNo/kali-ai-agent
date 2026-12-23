# API REFERENCE

Base : `/api/v1`. Authentification : `Authorization: Bearer <jwt>` (sauf `auth/login`, `health`). Erreur uniforme : `{"detail": {"code", "message", "context"}}`.
Documentation interactive : `/docs` (Swagger UI).

## Authentification
| Méthode | Chemin | Rôle requis |
|---|---|---|
| POST | `/auth/login` | — (retourne `mfa_required` + `mfa_token` si MFA activée) |
| POST | `/auth/mfa/verify` | jeton MFA |
| POST | `/auth/logout` | authentifié |
| GET | `/auth/me` | authentifié |
| POST | `/auth/mfa/setup`, `/auth/mfa/enable`, `/auth/mfa/disable` | authentifié |

## Administration
`GET/POST /users`, `PATCH /users/{id}/role`, `GET /audit-logs`, `GET/POST/DELETE /networks`.

## Système
`GET /health` (aussi à la racine), `GET /system/tools`, `GET /system/mode`, `GET /tools/catalog`, `PATCH /tools/{name}/enabled`, `GET /resources/status`.

## Découverte, scan, inventaire
`POST /scans/discover`, `POST /scans/scan`, `GET /scans`, `GET /hosts`, `GET /hosts/{id}`, `GET /services`, `GET /topology`.
`GET/POST /equipment/options|onboard`.

## Vulnérabilités
`GET /vulnerabilities`, `PATCH /vulnerabilities/{id}/status`, `GET /vulnerabilities/{id}/history`, `POST /vulnerabilities/correlate`, `GET /cves`, `POST /cves/import`, `POST /cves/sync`, `GET /mitre/techniques`, `GET /recommendations`, `POST /recommendations/{id}/approve`.

## Configurations
`GET/POST /backups`, `GET /backups/{id}/diff`, `POST /backups/{id}/restore`, `GET /backups/hosts/{host_id}/versions`, `GET /backups/{id}/integrity`, `POST /backups/{id}/verify-restore`, `GET /approvals`, `POST /approvals/{id}/decide`.

## Supervision, SOC, réponses
`POST /monitoring/poll`, `GET /monitoring/samples|snapshot|alerts`, `PATCH /monitoring/alerts/{id}`, `POST /monitoring/detect`, `GET /events/history`.
`GET /soc/overview`, `GET/POST /soc/incidents`, `GET/PATCH /soc/incidents/{id}`, `POST /soc/incidents/from-alerts`, `POST /soc/logs/ingest`, `GET /soc/events`, `GET /soc/hunt`, `GET /soc/playbooks`, `GET /soc/incidents/{id}/playbook`, `GET /soc/yara/status`, `POST /soc/yara/scan`.
`GET /dashboard/operations`.

## Missions (orchestration hybride)
`POST /missions` (analyse + plan + moteur), `GET /missions`, `GET /missions/{id}`, `POST /missions/{id}/run`, `POST /missions/{id}/stop`, `POST /missions/{id}/cancel`, `GET /missions/engines`, `GET /missions/runner-status`, `GET /missions/coordinators`.

## Assessments, campagnes, autonomie, automatisation
`GET /platform/security-audit`, `POST /redteam/run`, `POST /web/assess`, `GET /redteam/attack-paths`, `POST /blueteam/{baseline,capture,lynis}`, `GET /blueteam/interfaces`, `POST /purple/evaluate`, `GET /purple/metrics`.
`GET/POST /campaigns`, `GET /campaigns/status`, `GET /campaigns/{id}`, `POST /campaigns/{id}/{submit,decision,start,stop,report}`.
`GET /autonomy/status`, `POST /autonomy/{start,stop}`.
`GET /automation/status|actions|jobs`, `POST /automation/jobs`, `PATCH/DELETE /automation/jobs/{id}`, `POST /automation/jobs/{id}/run|dry-run`.

## IA et rapports
`GET /ai/providers`, `GET /ai/settings`, `PUT/DELETE /ai/settings/{provider}`, `POST /ai/chat`, `GET/POST /knowledge/documents`, `GET /knowledge/search`.
`GET/POST /reports`, `GET /reports/{id}/download`.

## WebSocket
`/ws/events` — jeton via sous-protocole `bearer, <jwt>` (le paramètre `?token=` reste un repli documenté).
