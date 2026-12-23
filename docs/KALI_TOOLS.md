# KALI TOOLS

## Principe
27 outils en liste blanche, chacun décrit par un `ToolSpec` déclaratif (`backend/tools/base.py`) :
`name`, `binary`, `category` (passive/active/config_read/config_write), `passive`, `requires_root`,
`version_args`, `pre_flags` fixes, `args` (ArgRule → validateur strict), `parser`, `builtin` éventuel, `env_vars`.

Aucun outil n'est supposé installé : le registre détecte à chaque démarrage **installé / version / permissions / disponible / raison**.

## Intégrations
| Famille | Outils |
|---|---|
| Découverte | nmap (host discovery), netdiscover, arp-scan, fping |
| Scan/exposition | nmap, nmap NSE, nikto, whatweb, testssl.sh |
| Diagnostic | traceroute, mtr, iperf3, psutil |
| Capture/monitoring | tshark, tcpdump, zeek, suricata |
| Audit | lynis, greenbone |
| Config/inventaire | snmp, ssh_config_read, local_config_read |
| Outils locaux réels | local_host_inventory, local_arp_table, local_tcp_probe, local_icmp_latency |
| Divers | scapy |

## Kali Tool Manager (`GET /api/v1/tools/catalog`)
Chaque fiche ajoute aux données réelles : équipe (red/blue/core), niveau de risque, capacités, modes supportés, format de sortie, dépendances, timeout, et **enabled** (interrupteur administrateur audité, appliqué par l'exécuteur).

## Exécution sécurisée
`backend/tools/executor.py` : liste blanche → validation des arguments → périmètre autorisé → permissions → état admin → porte de ressources → `subprocess.run(shell=False)` avec timeout et limites CPU/RAM → `ToolInvocation` journalisée.
Les IA ne peuvent jamais contourner ces contrôles ; aucun outil n'est installé automatiquement.

## Limites
Sur un hôte sans outils Kali, ils sont `unavailable` et l'UI l'affiche. Les outils nécessitant root (tcpdump, tshark, arp-scan, scapy) exigent des privilèges (sudo ou capacités).
