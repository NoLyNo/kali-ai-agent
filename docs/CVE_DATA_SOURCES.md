# CVE DATA SOURCES

## Existant (backend/vulnerabilities/feeds.py)

| Source | Fonction | Comportement réel |
|---|---|---|
| NVD API 2.0 | `sync_nvd(keyword, max_results)` | recherche par mot-clé, pagination limitée au paramètre, clé API optionnelle (`NVD_API_KEY`), erreurs retournées (`status: error`) |
| CISA KEV | `sync_cisa_kev()` | télécharge le catalogue JSON officiel, marque `kev=true` |
| FIRST EPSS | `sync_epss(cve_ids)` | scores EPSS par CVE (max 100 par appel) |
| Import hors ligne | `import_cves(records)` | JSON validé (CVE ID), source conservée (`source`) |

Limites réelles constatées : pas d'état par source (dernière synchro), pas de cache persistant, pas de pagination au-delà d'un appel, pas de connecteur CVE.org/OSV/bulletins constructeurs, pas d'endpoint de statut des sources.

## Architecture des connecteurs (cible)

```
sources/
├── base.py              # SourceConnector : fetch(paginated), cache, état, validation, log
├── nvd.py               # NVD API 2.0 (clé optionnelle, rate limit)
├── cve_org.py           # CVE.org / CVE Services (API officielle)
├── kev.py               # CISA KEV
├── epss.py              # FIRST EPSS
├── osv.py               # OSV (écosystèmes open source)
└── vendor_bulletins.py  # bulletins constructeurs via import JSON validé
```

Contrat commun proposé :

```python
class SourceConnector(ABC):
    name: str
    requires_key: bool = False
    def fetch(self, *, cursor: str | None = None, limit: int = 100) -> dict: ...
    def normalize(self, raw: dict) -> list[dict]: ...
    def status(self) -> dict:  # dernière synchro, résultat, erreur, éléments
        ...
```

Chaque enregistrement normalisé contient au minimum : `cve_id`, `description`, `cvss_score`, `cvss_vector`, `epss_score`, `kev`, `affected_cpe`, `affected_versions`, `reference_urls`, `published`, `last_modified`, `source`, `source_fetched_at`.

## Règles

1. **Fraîcheur** : chaque donnée porte sa date de récupération ; l'API renvoie l'âge et une donnée périmée n'est jamais présentée comme actuelle.
2. **Erreurs et quotas** : erreurs HTTP renvoyées telles quelles (sans clé), backoff documenté, aucune boucle infinie.
3. **Pagination** : curseurs/offsets bornés, taille de page configurable.
4. **Cache** : table `cve_sources` (dernier curseur, dernière synchro, statut) + cache mémoire borné avec expiration.
5. **Validation** : identifiant CVE validé strictement, champs tronqués, JSON externe traité comme donnée non fiable.
6. **Journalisation** : synchro et imports tracés (acteur, source, nombre d'éléments, résultat), jamais de clé API.
7. **Hors ligne** : l'import JSON reste le mode sans réseau (bulletins constructeurs inclus, `source="vendor_bulletin"`).

## Priorité d'intégration
1. Statut des sources + cache (indispensable).
2. OSV (open source local, gratuit).
3. CVE.org (source canonique).
4. Bulletins constructeurs (import validé).
