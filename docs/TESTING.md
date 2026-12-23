# TESTING

## Backend (pytest) — 71 tests, validés sous Windows et Kali Linux
```bash
python -m pytest tests/ -q
```
Base SQLite isolée par session, `.env` de test via `tests/conftest.py` (mode audit, `AUTHORIZED_NETWORKS=127.0.0.1/32`, admin bootstrap).

| Fichier | Couverture |
|---|---|
| `test_phase3_4.py` | auth, RBAC, outils, parseurs, politique |
| `test_phases_5_to_12.py` | découverte/scan réels, CVE/corrélation, sauvegardes, autonomie, monitoring, RAG/IA, rapports, agents, onboarding, dashboard, WS |
| `test_assessments.py` | sécurité plateforme, Red Team, baseline, Purple, métriques, campagnes |
| `test_soc.py` | ingestion de journaux, incidents, YARA |
| `test_config_center.py` | versions, intégrité (avec altération), restauration approuvée |
| `test_mitre_and_ir.py` | catalogue MITRE, historique findings, playbooks |
| `test_new_agents.py` | 5 agents supplémentaires |
| `test_automation.py` | tâches planifiées, dry-run, exécution, RBAC |
| `test_tools_resources.py` | Tool Manager, kill switch, Resource Manager, throttling |
| `test_security_hardening.py` | TOTP RFC 6238, MFA complet, politique de mots de passe, en-têtes, WS sous-protocole, migrations |

Principes : chaque test utilise des données réelles temporaires ; les outils absents sont testés dans leur branche `unavailable` honnête ; aucun test ne dépend d'un service externe.

## Frontend (Vitest + Testing Library)
```bash
cd frontend && npm test
```
9 tests : helpers UI (badges, états vides, dates) et client API (mapping d'erreurs, déconnexion sur 401, pas de déconnexion sur échec de login, jeton Bearer).

Note : `npm audit` signale des vulnérabilités dans la chaîne de test (vitest/jsdom) ; elles ne sont pas embarquées dans le build de production et seront corrigées lors d'une mise à niveau majeure de l'outillage.

## TypeScript
`npx tsc --noEmit` (strict) et `npm run build` doivent rester verts.

## Ce qui n'est pas couvert
Tests de charge, tests E2E navigateur automatisés (Playwright), tests d'intégration avec PostgreSQL/Redis, exécution réelle des outils Kali (dépend de l'hôte).
