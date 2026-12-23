# Changelog

Tous les changements notables de ce projet sont documentés ici.
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) · Versionnement : SemVer.

## [Unreleased]

### À traiter (dette d'outillage mesurée)
- 198 avertissements ruff hors F (UP017 x114, I001 x36, UP037 x14, UP042 x10, E402 x7, UP035 x5, autres).
- 73 erreurs mypy (mode non strict) - typage à renforcer.
- 9 modules sous 50 % de couverture (dont `tools/monitoring/snmp.py` 23 %, `vulnerabilities/feeds.py` 27 %, `discovery/interfaces.py` 0 %).
- Chaîne de test frontend : 5 vulnérabilités npm dev-only (vitest/jsdom), 0 en production.

## [0.1.0] - 2026-12-23

### Added
- Backend FastAPI : authentification JWT + sessions révocables, MFA TOTP, RBAC, rate limiting, journal d'audit append-only.
- Exécuteur contrôlé : liste blanche de 28 outils, validation déclarative des arguments, périmètre autorisé, limites CPU/RAM, timeouts, `shell=False`.
- 14 agents spécialisés, orchestrateur central et moteur d'orchestration hybride (moteur Python + LangGraph optionnel + sélecteur tracé).
- Missions persistantes : planification, dépendances, approbations humaines, dry-run réel (`SIMULATED` ≠ `EXECUTED`), arrêt coopératif, checkpoints et reprise.
- Assistant IA : 15 intentions + UNKNOWN, modes spécialisés, mémoire à quatre couches, RAG local hybride (lexical + BM25) avec citations, routeur de modèles déterministe, garde-fous (injection de prompt, jailbreak, redaction), évaluation qualité.
- Intelligence de sécurité : CVE (NVD, CVE.org, OSV, KEV, EPSS, bulletins), SBOM (CycloneDX/SPDX), posture de sécurité, surface d'attaque, correctifs, chemins d'attaque, architecte et graphe de connaissances relationnel.
- SOC : incidents structurés, ingestion de journaux, YARA, playbooks de réponse, alertes.
- Gestion des équipements : découverte automatique (AUTO/EXTENDED/MANUAL), inventaire fusionné, identification avec preuves, interfaces, adaptateurs SSH/SNMPv3/HTTPS-REST/WinRM et identifiants chiffrés.
- Sauvegardes de configuration chiffrées (Fernet + SHA-256), versionnage, intégrité, diff expliqué et restauration approuvée.
- Privilèges : moteur d'autorisation hybride A/B/C/D, gestionnaire de privilèges (polkit/PTY locaux, sessions sans secret), planificateur de tâches prioritaire.
- Dashboard React/TypeScript : 30+ sections, WebSocket temps réel.
- Frontend : React 18, TypeScript strict, Tailwind, Recharts, Vite ; 9 tests Vitest.
- Migrations Alembic (29 révisions), documentation technique (34 documents), Dockerfile/compose et scripts d'exploitation.

### Security
- Refus de démarrer avec un `JWT_SECRET` d'exemple ou faible.
- Secrets chiffrés au repos et jamais renvoyés par l'API.
- Approbations liées à l'opération exacte (empreinte) et séparation des devoirs.
- Contenus externes traités comme données non fiables, jamais comme instructions.
- Aucune commande arbitraire générée par un LLM : exécution uniquement via l'exécuteur contrôlé.

### Known limitations
- Les outils Kali ne sont disponibles que sur un hôte Kali réel (déclarés indisponibles ailleurs, jamais simulés).
- L'authentification privilégiée réelle (polkit/PTY) doit être validée sur Kali.
- IPv6 est détecté mais non sondé.
- Pas d'embeddings neuronaux RAG (contrainte 8 Go) : recherche lexicale/BM25 + reranking déterministe.
