# CVE API SPECIFICATION

Conventions existantes : préfixe `/api/v1`, authentification Bearer, RBAC (`read`, `analyze`, `scan`, `backup`, `monitor`, `configure`, `approve`), erreurs uniformes `{"detail": {"code", "message", "context"}}`, OpenAPI sur `/docs`.

## Existant (opérationnel)

| Méthode | Chemin | Rôle |
|---|---|---|
| GET | `/api/v1/cves` | liste paginée |
| POST | `/api/v1/cves/import` | import JSON offline |
| POST | `/api/v1/cves/sync` | synchronisation NVD/KEV/EPSS |
| GET | `/api/v1/vulnerabilities` | findings (filtre statut) |
| PATCH | `/api/v1/vulnerabilities/{id}/status` | décision analyste |
| GET | `/api/v1/vulnerabilities/{id}/history` | historique d'audit |
| POST | `/api/v1/vulnerabilities/correlate` | corrélation |
| GET | `/api/v1/mitre/techniques` | ATT&CK |
| GET | `/api/v1/recommendations` | recommandations |
| POST | `/api/v1/recommendations/{id}/approve` | approbation |

## Cible (adaptée aux conventions existantes)

| Méthode | Chemin demandé | Proposition réelle | Permission |
|---|---|---|---|
| GET | `/cve/search` | `/api/v1/cves/search?q=&product=&cpe=&severity=&kev=&published_after=&limit=&offset=` | read |
| GET | `/cve/{cve_id}` | `/api/v1/cves/{cve_id}` (n'existe pas encore) | read |
| GET | `/cve/sources/status` | `/api/v1/cves/sources/status` | read |
| POST | `/vulnerabilities/scan` | `/api/v1/vulnerabilities/scan` {target?, host_id?} → détection sur inventaire réel | scan |
| GET | `/vulnerabilities/{id}` | `/api/v1/vulnerabilities/{finding_id}` | read |
| GET | `/vulnerabilities/summary` | `/api/v1/vulnerabilities/summary` (par gravité/statut/équipement) | read |
| POST | `/vulnerabilities/analyze` | `/api/v1/vulnerabilities/analyze` {finding_id} → analyse IA ancrée (assistant) | analyze |
| POST | `/remediation/plan` | `/api/v1/remediation/plan` {finding_id} → crée un plan brouillon sourcé | analyze |
| GET | `/remediation/plans` | `/api/v1/remediation/plans` | read |
| POST | `/remediation/{id}/approve` | `/api/v1/remediation/{id}/approve` → passe par `ApprovalRequest` | approve |
| POST | `/remediation/{id}/verify` | `/api/v1/remediation/{id}/verify` → re-scan ciblé / contrôle version | backup |

Règles : ordre des routes statiques avant `{id}`, validation Pydantic, pagination bornée (max 200), journalisation d'audit pour toute mutation, aucune donnée secrète renvoyée.

## Contrats (extraits)

```python
class CVESearchFilters(BaseModel):
    q: str | None = None
    product: str | None = None
    cpe: str | None = None
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    kev: bool | None = None
    published_after: date | None = None
    limit: int = Field(default=50, le=200)
    offset: int = 0

class RemediationPlanRequest(BaseModel):
    finding_id: str = Field(min_length=2, max_length=64)

class RemediationApproval(BaseModel):
    decision: Literal["approve", "reject"]
    justification: str = Field(min_length=3, max_length=1000)
```

## Statut des sources

```json
{
  "sources": [
    {"name": "nvd", "enabled": true, "last_sync_at": "2026-12-23T10:00:00Z", "last_status": "ok", "items": 1200, "requires_key": false, "stale": false},
    {"name": "kev", "enabled": true, "last_sync_at": "2026-12-22T09:00:00Z", "last_status": "ok", "items": 1100, "requires_key": false, "stale": true}
  ],
  "note": "Une source périmée est signalée : ses données ne sont jamais présentées comme actuelles."
}
```
