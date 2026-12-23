# CVE INTELLIGENCE ARCHITECTURE

> Phase 0 du plan « CVE & Vulnerability Intelligence Engine » : audit du dépôt `kali-ai-agent` et conception.
> **Aucune implémentation faite.** À valider avant la Phase 1.

## 1. Audit de l'existant (vérifié dans le code)

| Composant | Emplacement | État réel |
|---|---|---|
| Modèle CVE | `database/models.py` → `CVE` | cve_id, description, CVSS + vecteur, EPSS, KEV, CPE affectés, versions affectées, références, source, publication/modification |
| Flux CVE | `vulnerabilities/feeds.py` | NVD (recherche par mot-clé, max résultats), CISA KEV, EPSS, import offline JSON ; upsert avec validation d'identifiant |
| Corrélation | `vulnerabilities/correlator.py` | service ↔ CVE par produit/CPE/version heuristique, statuts `potential/unverified/confirmed/false_positive`, **apprentissage** des décisions analyste, indice de confiance |
| Findings | `Finding` | sévérité, CVSS, EPSS, KEV, statut, preuve, correctif recommandé, vérification |
| Recommandations | `recommendations/engine.py` + table | risque, priorité, solution, procédure, impact, rollback, sources, approbation |
| Agents | `VulnerabilityAnalysisAgent` (correlate, sync_feeds, import_cves, set_status), `FirewallSecurityAgent`, `ActiveDirectorySecurityAgent` | actions réelles |
| Orchestrateur | missions, approbations, exécution sécurisée | réutilisable |
| Assistant IA | intention `VULNERABILITY_ANALYSIS`, RAG, outils | réutilisable |
| API | `GET /cves`, `POST /cves/import`, `POST /cves/sync`, `GET/PATCH /vulnerabilities[...]`, `POST /vulnerabilities/correlate`, `GET /recommendations`, `POST /recommendations/{id}/approve` | opérationnelle |
| Interface | page Vulnérabilités + revue | opérationnelle |
| Tests | import/corrélation, statuts honnêtes, apprentissage | verts |

**Manquent réellement** : connecteurs CVE.org/OSV/bulletins constructeurs avec cache/pagination/état par source, statuts `ACCEPTED_RISK` et `REMEDIATED`, recherche CVE avancée (par CPE, gravité, KEV, dates), score de risque multi-facteurs justifié, plans de remédiation persistants (approbation → exécution → vérification), interface CVE dédiée, endpoints `/cve/*` et `/remediation/*`.

## 2. Les trois fonctions du produit (séparation proposée)

```mermaid
flowchart LR
  A[CVE Search] -->|comprendre| B[Vulnerability Detection]
  B -->|affecte mon infra ?| C[AI Remediation]
  C -->|corriger + vérifier| B
  S[(Sources CVE<br/>NVD · CVE.org · KEV · EPSS · OSV · constructeurs)] --> A
  INV[(Inventaire réel<br/>hôtes · services · versions · configs)] --> B
```

1. **CVE Search** : rechercher et comprendre les vulnérabilités connues (aucune conclusion sur l'infrastructure).
2. **Vulnerability Detection** : déterminer si l'infrastructure est réellement affectée (correspondance + preuves + statut honnête).
3. **AI Remediation** : proposer, faire approuver, préparer et vérifier les corrections.

## 3. Architecture cible intégrée (pas de second orchestrateur)

```
Admin / Assistant IA / Agents
        │
        ▼
AI Assistant Engine (existant)  ── intention VULNERABILITY_ANALYSIS
        │
        ▼
Central Orchestrator (existant) ── missions, approbations, exécution sécurisée
        │
        ▼
VulnerabilityAnalysisAgent (existant, étendu : analyze / plan_remediation)
        │
        ▼
backend/vulnerabilities/  (module étendu, PAS un second orchestrateur)
├── sources/        nvd.py  cve_org.py  kev.py  epss.py  osv.py  vendor_bulletins.py  base.py(cache, pagination, état)
├── search.py       recherche CVE avancée (id, produit, CPE, gravité, KEV, dates, mots-clés)
├── detection.py    (étend correlator) correspondance version + preuves + statuts 6 valeurs
├── risk.py         score multi-facteurs justifié
├── remediation.py  recommandations, plans, approbation, exécution contrôlée, vérification
└── service.py      façade pour les agents et l'API
```

Réutilisation obligatoire : `CVE`, `Finding`, `Recommendation`, `ApprovalRequest`, `ConfigBackup`, exécuteur contrôlé, journal d'audit, RAG, contrats de missions.

## 4. Flux de bout en bout (cible)

```mermaid
sequenceDiagram
  participant A as Agent/Assistant
  participant O as Central Orchestrator
  participant D as Detection
  participant R as Risk
  participant P as Remediation
  participant H as Humain
  A->>O: mission « analyse CVE »
  O->>D: corrélation inventaire ↔ CVE
  D-->>O: findings + preuves + statuts
  O->>R: priorisation justifiée
  R-->>O: scores + raisons
  O->>P: plan de remédiation proposé
  P-->>O: plan (solution, impact, rollback, validation)
  O->>H: approbation requise
  H-->>O: approuvé
  O->>P: exécution contrôlée (sauvegarde préalable)
  P->>D: vérification après correction
```

## 5. Décisions proposées (à valider)

1. Étendre le module `vulnerabilities/` existant au lieu d'en créer un autre ; `CVE`/`Finding`/`Recommendation` restent les tables centrales.
2. Les connecteurs sont indépendants, avec état par source (dernière synchro, succès/erreur) ; une donnée ancienne est affichée avec sa date et n'est jamais présentée comme actuelle.
3. Une correspondance approximative reste `POTENTIAL`/`UNVERIFIED` ; `CONFIRMED` exige une preuve vérifiable (jamais une version seule).
4. Le score de priorité est calculé et **expliqué facteur par facteur** ; CVSS n'est qu'un facteur.
5. Aucun correctif n'est exécuté sans approbation humaine, sauvegarde préalable et procédure de retour arrière via l'exécuteur sécurisé existant.
6. Aucune commande de correction n'est générée par un LLM : les plans citent une source vérifiable ou restent « à vérifier avec la documentation constructeur ».

## 6. Risques techniques

| Risque | Gravité | Mitigation |
|---|---|---|
| Faux positifs de correspondance de version | haute | statuts honnêtes, preuves, confidence, validation analyste |
| Backports Linux (version affichée ≠ vulnérabilité) | haute | ne jamais confirmer sans preuve, champ notes de distribution |
| Volume/quotas des API CVE | moyenne | cache, pagination, synchro incrémentale, import offline |
| Correctif inventé | critique | source obligatoire, pas de commande générée par LLM |
| Duplication avec l'existant | moyenne | extension du module, tests de non-régression |
| RAM 8 Go | moyenne | pas d'embedding permanent, synchronisation bornée |

## Documents de cette phase
`CVE_DATA_SOURCES.md` · `VULNERABILITY_DETECTION.md` · `RISK_PRIORITIZATION.md` · `AI_REMEDIATION_ENGINE.md` · `CVE_DATABASE_SCHEMA.md` · `CVE_API_SPECIFICATION.md` · `CVE_SECURITY_MODEL.md` · `CVE_DEVELOPMENT_ROADMAP.md`
