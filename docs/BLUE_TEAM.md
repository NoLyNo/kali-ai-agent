# BLUE TEAM

## Objectif
Détecter, qualifier et documenter les faiblesses et incidents sur l'infrastructure autorisée, **sans dépendre d'un LLM** : la détection est déterministe.

## Composants
- **Baseline d'inventaire** : empreinte des hôtes/ports ; toute nouveauté génère une alerte (`B001` nouvel hôte, `B002` nouveau port) et est comparée à la baseline précédente.
- **Captures réelles** (tshark/tcpdump) : filtres en liste blanche uniquement (`arp`, `telnet`, `ftp`, `http`, `syn_scan`), analyse des anomalies :
  - ARP : IP revendiquée par plusieurs MAC (spoofing suspect),
  - protocoles en clair (telnet/ftp/http),
  - scan SYN : une source tentant ≥ 10 ports distincts.
- **Règles de détection** (`backend/detection/engine.py`, 8 règles) : hôte injoignable, latence élevée, perte de paquets, CISA KEV, CVSS critique, anomalie de configuration, nouvel hôte, nouveau service.
- **Ingestion de journaux** (`POST /soc/logs/ingest`) : syslog/sshd/sudo normalisés en `SecurityEvent` (ligne brute conservée), détections `E001` force brute SSH, `E002` échecs sudo, `E003` succès après échecs → alertes + incidents.
- **Incidents** : cycle de vie `new → investigating → contained → resolved → closed / false_positive`, assignation, chronologie, playbooks de réponse.
- **YARA** : analyse statique d'échantillons (5 règles réelles) si `yara-python` est installé, sinon déclaré indisponible.
- **Durcissement** : Lynis s'il est installé ; audit des configurations sauvegardées (paramètres faibles + durcissement absent).
- **Dérive de configuration** : diff unifié + anomalies expliquées en français (risque, recommandation).

## Limites
La collecte temps réel `journalctl`/`auditd`, YARA et les captures dépendent des droits et outils réels de l'hôte ; toute indisponibilité est affichée telle quelle.
