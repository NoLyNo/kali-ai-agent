# RED TEAM

## Périmètre
Uniquement des réseaux/équipements dont vous êtes propriétaire ou pour lesquels vous avez une autorisation **écrite**. Toute cible hors `AUTHORIZED_NETWORKS` (ou plages validées en base) est refusée côté serveur (HTTP 403).

## Niveaux de campagne
- **R1 — Reconnaissance** : découverte et exposition des ressources autorisées.
- **R2 — Security assessment** : services, vulnérabilités et configurations (détection de versions optionnelle).
- **R3/R4** (exploitation, post-exploitation) : **refusés** par la plateforme — laboratoire isolé et approbations dédiées non implémentés. Ne sont jamais développés : persistance furtive, évasion, destruction, exfiltration.

## Cycle de vie d'une campagne (`/api/v1/campaigns`)
1. Création (cible autorisée, niveau R1/R2, outils autorisés, risque) → `pending`/`draft`.
2. Soumission → création d'une `ApprovalRequest` (`redteam_campaign`).
3. Décision humaine (approbation) ; une campagne `high`/`critical` ne peut pas être approuvée par son auteur.
4. Démarrage (re-vérifie le périmètre), exécution bornée (2 hôtes max, ports connus), arrêt coopératif.
5. Résultats et preuves persistés, rapport HTML généré et lié.

## Red Team non destructif (`/api/v1/redteam/run`)
Découverte réelle → scan → exposition web optionnelle (WhatWeb/Nikto) → corrélation CVE → **chemins d'attaque théoriques** enregistrés comme hypothèses (`hypothesis=true`) avec technique MITRE ATT&CK, détection attendue attendue et résultat Purple.

## Outils
Nmap (host discovery, NSE), Netdiscover, ARP-scan, Fping, Traceroute, Nikto, WhatWeb, Testssl.sh, Greenbone, SNMP… Leur disponibilité réelle est affichée ; un outil absent n'est jamais simulé.
