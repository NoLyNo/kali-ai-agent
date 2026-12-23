# ROADMAP

## État du plan X (12 phases)

| Phase | Contenu | État |
|---|---|---|
| 0 | Audit intégral du dépôt | ✅ `docs/PHASE0_AUDIT.md` |
| 1 | Fondations et sécurité | ✅ JWT durci, MFA TOTP, rate limiting, en-têtes, migrations Alembic, tests sécurité |
| 2 | Tool Manager + exécuteur | ✅ Fiches outils, kill switch admin, Resource Manager LIGHT/STANDARD/ADVANCED, porte RAM/concurrence |
| 3 | Red Team recon/évaluation | ✅ Campagnes R1/R2 approuvées, exposition web, chemins d'attaque hypothèses MITRE |
| 4 | Blue Team SOC | ✅ Baseline, captures tshark, 8 règles, ingestion de journaux, incidents, YARA, playbooks |
| 5 | Configurations et sauvegardes | ✅ Versions, intégrité SHA-256, vérification post-restauration, explications de dérive |
| 6 | Vulnerability Management + IR | ✅ CVE/KEV/EPSS, corrélation apprenante, historique, MITRE, playbooks |
| 7 | Exploitation Validation (labo) | ⛔ Non implémentée volontairement (labo isolé + approbation explicites requis) |
| 8 | Purple Team | ✅ Validation détecté/manqué/non testé, couverture, écarts, MTTD/MTTR, faux positifs |
| 9 | Orchestrateur + RAG | ✅ 14 agents ; RAG lexical (embeddings sémantiques non faits) |
| 10 | Automatisation | ✅ Tâches planifiées persistantes, planificateur stoppable, dry-run, exécution contrôlée |
| 11 | Dashboard | ✅ 22 sections affichées (25 exigées couvertes par regroupement) |
| 12 | Tests + documentation | ✅ 71 tests backend, 9 tests frontend, 16 documents |

## Limites connues
- Intégrations Kali actives à valider sur un hôte Kali complet (nmap/tshark/greenbone/lynis réels).
- Collecte SSH/SNMP réelle des configurations constructeurs (clé SSH et équipements requis).
- PostgreSQL et Docker : code/fichiers fournis, non exécutés sur l'hôte de dev.
- RAG lexical (pas d'embeddings neuronaux) ; `yara-python` optionnel.
- Validation d'exploitation (Phase 7) : hors périmètre tant qu'un laboratoire isolé n'existe pas.

## Plan d'orchestration hybride (Python Custom Engine + LangGraph)
Phases 0 à 10 livrées : audit/conception, contrats Pydantic, Task Manager persistant, analyseur/planificateur/orchestrateur central, moteurs d'exécution, porte de sécurité avec approbations, agents pilotes, 4 coordinateurs, mémoire IA, interface Missions, tests de sécurité et index vérifiés. Moteur LangGraph optionnel (non installé sur l'hôte de référence).

## Prochaines étapes recommandées
1. Valider les outils Kali réels dans la VM (scans, captures, Lynis).
2. Épingler le réseau de la VM (IP fixe ou NAT + redirection) pour un accès stable.
3. Ajouter des tests E2E navigateur (Playwright).
4. Envisager des embeddings RAG si un modèle léger s'avère compatible 8 Go.
