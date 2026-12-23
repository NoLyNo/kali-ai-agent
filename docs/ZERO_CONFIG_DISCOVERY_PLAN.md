# ZERO-CONFIG AUTOMATIC NETWORK DISCOVERY - AUDIT & INTEGRATION PLAN

> Audit du dépôt réel et plan d'intégration (2026-12-23).
> **Aucune modification de code n'a été faite.** À valider avant implémentation.

## 1. Audit de l'existant (vérifié)

| Composant | Emplacement | État réel |
|---|---|---|
| Inventaire local | `tools/builtin.py::local_host_inventory` | interfaces psutil : nom, IPv4, MAC, up/down, vitesse - **pas de masque, pas de passerelle, pas de routes, pas d'IPv6** |
| Découverte | `discovery/engine.py` | ARP/ICMP/TCP, **cible CIDR obligatoire**, fusion multi-sources, observations datées |
| Jobs | `discovery/jobs.py` | persistants, un seul à la fois, annulation coopérative |
| API | `api/routers/discovery.py` | `POST /discovery/start {cidr}` (périmètre vérifié), statut, annulation, inventaire |
| Inventaire | `hosts/services/topology_edges` | central, partagé par toutes les fonctions |
| Périmètre | `AUTHORIZED_NETWORKS` + table `authorized_networks` | vérifié côté serveur (`PolicyGuard`) |
| Interfaces de test | `discovery/interfaces.py` | collecte locale psutil (nom, IP, MAC) |
| Table ARP | `local_arp_table` | lecture réelle du cache OS |
| SNMP | outil `snmp` (v2c env ou SNMPv3 via store chiffré) | lecture seule |
| Équipements UI | `EquipmentOnboarding.tsx` + `DiscoveryInventory.tsx` | découverte avec CIDR saisi, inventaire, détail 9 onglets, connexions |
| Assistant IA | mémoire opérationnelle enrichie | compteurs d'équipements réels |
| Topologie/CVE | modèles existants | intégrables |

## 2. Écarts à combler

1. Détection complète des interfaces : **masques/prefixes, passerelle par défaut, table de routage, type d'interface, IPv6** manquants.
2. Calcul automatique des sous-réseaux directement connectés et **intersection avec le périmètre autorisé**.
3. Mode AUTO sans saisie IP/CIDR.
4. Scopes étendus proposés (routes, interfaces routeur) **sans scan automatique** tant qu'ils ne sont pas autorisés.
5. UI à trois modes avec AUTO par défaut.
6. IPv6 : aucune méthode de découverte IPv6 implémentée aujourd'hui (à déclarer).
7. Sources annexes (baux DHCP, LLDP/CDP, tables MAC) : import/lecture uniquement quand autorisé et disponible.

## 3. Conception

### 3.1 Détection automatique des interfaces

Nouvel outil builtin `local_network_facts` (liste blanche, aucun argument) :
- `psutil.net_if_addrs()` : IPv4 **et IPv6** avec `netmask` → préfixe CIDR exact ;
- `psutil.net_if_stats()` : état up/down, vitesse ;
- type d'interface déduit du nom/état (loopback, ethernet, wifi, virtuel) - **indiqué comme heuristique** ;
- passerelle par défaut + table de routage via commandes système **fixes et read-only** (`ip -4 route` / `route print` sous Windows) exécutées en `shell=False` avec argv constant, comme le fait déjà `ping` (aucune entrée utilisateur).

Retour normalisé :
```json
{
  "interfaces": [
    {"name": "eth0", "type": "ethernet", "is_up": true, "ipv4": [{"address": "192.168.1.51", "prefix": 24}], "ipv6": [{"address": "fe80::1", "prefix": 64}], "mac": "08:00:..."}
  ],
  "default_gateway": "192.168.1.1",
  "routes": [{"destination": "192.168.1.0/24", "device": "eth0", "connected": true}]
}
```

### 3.2 Sous-réseaux locaux et autorisation

```
local_subnet = ip_network(f"{address}/{prefix}", strict=False)      # directement connecté
eligible      = local_subnet ∩ AUTHORIZED_NETWORKS (env + DB)      # seul ce qui peut être sondé
proposed      = local_subnet ou route non autorisée                 # affiché, JAMAIS sondé
```
- Jamais de scan d'un réseau routé simplement parce qu'il apparaît dans la table de routage.
- Une proposition indique la raison : « non autorisé - ajoutez la plage dans Paramètres → Plages autorisées si vous y êtes autorisé ».

### 3.3 Découverte automatique des équipements
Réutilise `run_discovery` (ARP, ICMP, TCP borné) sur chaque scope éligible, séquentiellement (8 Go), annulation entre scopes. IPv6 : proposé uniquement tant qu'aucune sonde IPv6 n'est disponible (déclaré honnêtement).

### 3.4 Inventaire automatique
Réutilisé tel quel : fusion, observations datées, identification, historique, déduplication MAC. Aucune information manquante n'est inventée.

### 3.5 Découverte étendue
Sources : routes locales, interfaces de routeur (SNMP autorisé), VLAN (configs sauvegardées), baux DHCP (import JSON validé), LLDP/CDP (configs ou SNMP). Chaque plage supplémentaire est **proposée**, l'extension exige l'autorisation explicite existante.

### 3.6 Interface utilisateur (page Équipements)
Trois modes, AUTO par défaut :
- **AUTO DISCOVERY** (par défaut) : un bouton unique → détecte les interfaces, calcule les scopes éligibles, les affiche, lance la découverte, montre la progression et les équipements trouvés. Aucune saisie IP.
- **EXTENDED DISCOVERY** : liste des sous-réseaux proposés + champ des plages explicitement autorisées.
- **MANUAL DISCOVERY** : CIDR/IPS libres (fonction actuelle).

Aperçu avant lancement : interfaces (nom, état, IP/prefix), scope éligible, propositions non autorisées, méthodes disponibles.

## 4. API proposée

| Méthode | Chemin | Rôle | Permission |
|---|---|---|---|
| GET | `/api/v1/discovery/local-scopes` | interfaces, sous-réseaux locaux, éligibles, proposés (aucun scan) | read |
| POST | `/api/v1/discovery/auto/start` | `{}` → job AUTO sur les scopes éligibles (périmètre revérifié) | discover |
| POST | `/api/v1/discovery/start` | étendu : `{mode: "manual"|"extended", cidr?, subnets?}` | discover |
| GET/POST | `/api/v1/discovery/jobs[/{id}/cancel]` | existant, enrichi du mode et des scopes | read/discover |

Le job enregistre `mode` et `scopes` effectifs ; la progression expose les scopes traités.

## 5. Sécurité (règles appliquées)

- Périmètre effectif validé côté serveur avant chaque scope (intersection stricte).
- Aucun scan des réseaux routés non autorisés : seulement affichés comme propositions.
- Pas de contournement de segmentation : on ne sonde que ce qui est directement connecté ET autorisé.
- Aucun test intrusif, aucune devinette d'identifiants ; découverte séparée de l'authentification de gestion existante.
- Outils via l'exécuteur contrôlé ; rate limits, timeouts, audit, annulation d'urgence (job manager).
- L'outil `local_network_facts` n'accepte aucun argument utilisateur ; les commandes système sont fixes et en lecture seule.

## 6. Critères d'acceptation (mapping)

| # | Critère | Méthode prévue |
|---|---|---|
| 1 | Interfaces détectées automatiquement | test de `local_network_facts` (psutil réel) |
| 2 | Sous-réseau local identifié | test de calcul scope (127.0.0.0/8 loopback en test) |
| 3 | Démarrage sans saisir IP/CIDR | test API `POST /discovery/auto/start` |
| 4 | Équipements réels dans l'inventaire | test job AUTO + inventaire |
| 5 | Doublons fusionnés | test existant de fusion + test MAC |
| 6 | Équipements inconnus visibles | filtre identification existant |
| 7 | Sous-réseaux distants non autorisés | test 403 + proposition affichée |
| 8 | Annulation possible | test annulation coopérative |
| 9 | Horodatage et sources | observations datées existantes |
| 10 | Aucun équipement inventé | tests existants + revue |

## 7. Fichiers concernés

À modifier : `backend/tools/builtin.py` (ou nouveau module `tools/network/local_network_facts.py` + registre), `backend/api/routers/discovery.py`, `backend/discovery/jobs.py`, `backend/discovery/engine.py` (boucle multi-scopes), `frontend/src/components/DiscoveryInventory.tsx` (modes AUTO/EXTENDED/MANUAL), `frontend/src/types.ts`, `backend/database/models.py` (colonnes `mode`/`scopes` du job), `tests/test_discovery_jobs.py`.

Nouveaux : `backend/discovery/scopes.py` (calcul et autorisation), `backend/discovery/local_facts.py`, migration Alembic (`network_discovery_jobs.mode/scopes`), tests dédiés.

## 8. Risques et migration

| Risque | Gravité | Mitigation |
|---|---|---|
| Scan automatique d'un réseau non autorisé | critique | intersection stricte + test de refus + propositions non sondées |
| Découverte sur un lien de production inattendu | haute | rate limits, un job à la fois, annulation, ARP passif d'abord |
| Parsing de la table de routage plateforme-dépendant | moyenne | commandes fixes, parser tolérant, repli « passerelle inconnue » |
| Confusion IPv6 annoncée vs réelle | moyenne | déclarer la limite, ne rien inventer |
| Régression de l'API de découverte existante | moyenne | champ `cidr` conservé, tests existants verts |
| Colonnes de job modifiées sur base existante | faible | `server_default` + copie de sauvegarde avant migration |

## Décision attendue
Validez la conception (dont AUTO par défaut sur la page Équipements) pour démarrer l'implémentation par incréments : (1) `local_network_facts` + calcul des scopes, (2) job AUTO multi-scopes, (3) UI trois modes, (4) sources étendues.
