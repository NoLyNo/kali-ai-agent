# NETWORK DISCOVERY & MULTI-PROTOCOL DEVICE MANAGEMENT - PHASE 0

> Audit réel du dépôt `kali-ai-agent` et conception cible (2026-12-23).
> **Aucune implémentation faite.** À valider avant la Phase 1.

## 1. Audit de l'existant (vérifié dans le code)

| Composant | Emplacement | État réel |
|---|---|---|
| Page Équipements | `frontend/src/components/EquipmentOnboarding.tsx` | Formulaire manuel (IP unique, constructeur, utilisateur SSH, port, type de config, ports) + liste des équipements connus |
| API Équipements | `backend/api/routers/equipment.py` | `GET /equipment/options`, `POST /equipment/onboard` : enregistre l'hôte (périmètre vérifié), scanne, tente la collecte SSH, produit faiblesses + recommandations |
| Découverte réseau | `backend/scanners/discovery.py` | `DiscoveryEngine` : ordre passif d'abord (`local_arp_table`, `arp-scan`, `netdiscover`, `nmap_host_discovery`, `fping`), persistance des hôtes, `ScanResult` enregistré |
| Scan de ports/services | `backend/scanners/scanner.py` | nmap si installé (`-sT` par défaut, `-sV` optionnel), sinon sonde TCP locale |
| Inventaire | `hosts`, `services`, `topology_edges` | ip, mac, hostname, vendor, device_type, os_guess, status, criticality, management_protocol, first/last_seen, discovery_source, metadata |
| SSH équipements | `backend/backups/collector.py` + `adapters.py` | OpenSSH CLI, clé `BACKUP_SSH_KEY`, known_hosts strict, adaptateurs constructeurs (Cisco, Juniper, MikroTik, Fortinet, HP, Linux) |
| SNMP | `backend/tools/monitoring/snmp.py` | `snmpget` v2c uniquement, communauté en variable d'environnement, OIDs système standard (lecture seule) |
| Périmètre autorisé | `AUTHORIZED_NETWORKS` (.env) + table `authorized_networks` + UI Paramètres | vérifié côté serveur par `PolicyGuard` |
| Exécution sécurisée | `backend/tools/executor.py`, `resources/manager.py` | liste blanche, validation d'arguments, `shell=False`, timeouts, limites CPU/RAM, sémaphore, audit |
| RBAC | `backend/security/rbac.py` | viewer, analyst, operator, admin |
| Tests | `tests/test_phases_5_to_12.py`, `test_assessments.py`… | découverte réelle, scan TCP local, onboarding équipement (scan OK, échec SSH honnête) |

**Déjà réutilisable** : `Host`/`Service`/`TopologyEdge` comme inventaire unique, l'exécuteur contrôlé, le Resource Manager, le périmètre, les adaptateurs constructeurs SSH, `DiscoveryEngine`, `ScannerEngine`, l'audit, les contrats de missions et l'assistant IA.

## 2. Écarts par rapport au besoin

| Besoin | État |
|---|---|
| Jobs de découverte persistants (progression, annulation, historique) | ❌ |
| Observations multi-sources avec source + horodatage par donnée | ❌ |
| Identification (type d'équipement, OS, confiance, statut, preuves) | ⚠️ partiel (`device_type` par défaut, `os_guess` nmap) |
| Gestion multi-protocoles (SSH, SNMPv3, HTTPS/REST, WinRM, WMI) | ⚠️ SSH seulement + SNMPv2c lecture |
| Profils de connexion + références d'identifiants chiffrés | ❌ (clé SSH en variable d'environnement) |
| LLDP/CDP, baux DHCP, tables MAC | ❌ |
| Statuts distincts découvert / identifié / joignable / authentifié / géré | ❌ |
| Tableau de bord inventaire + page détail 9 onglets | ❌ |
| Interface de découverte (interface réseau, CIDR, exclusions, intensité, annulation) | ❌ |
| Fusion et déduplication des sources | ⚠️ partiel (unicité `hosts.ip`) |

## 3. Architecture cible

```mermaid
flowchart TB
  UI[Page Équipements - 3 sections + détail 9 onglets] --> API[FastAPI /api/v1]
  API --> DJ[Discovery Job Manager<br/>progression · annulation · historique]
  DJ --> DE[Discovery Engine multi-sources]
  DE --> SRC[ARP · ICMP · TCP · SNMP · LLDP/CDP · DHCP/MAC]
  SRC --> OBS[device_observations<br/>source + horodatage + preuve]
  OBS --> MERGE[Fusion / déduplication]
  MERGE --> ID[Identification Engine<br/>type · OS · confiance · statut]
  ID --> INV[(Inventaire: hosts · services · topology_edges)]
  INV --> CONN[Connection Manager<br/>SSH · SNMPv3 · HTTPS/REST · WinRM · WMI]
  CONN --> CRED[(Références d'identifiants chiffrés)]
  CONN --> EXEC[Secure Execution Engine<br/>liste blanche · validators · limites · audit]
  EXEC --> TOOLS[27 outils existants]
  INV --> TOPO[Carte réseau]
  INV --> VULN[Vulnérabilités / SBOM]
  INV --> MON[Supervision]
  INV --> AI[Assistant IA - données réelles]
```

Principes :
- **Un seul inventaire** : `hosts`/`services` étendus, pas d'inventaire parallèle.
- **Aucune manageabilité supposée** : un port ouvert ne prouve jamais qu'un équipement est gérable.
- La découverte active et l'inventaire passif ont des **permissions distinctes**.
- Les identifiants ne sont **jamais** stockés en clair, jamais renvoyés par l'API.

## 4. Conception UI (page Équipements)

### A. Découverte réseau
- Sélecteur d'interface réseau autorisée (liste réelle via le backend).
- CIDR autorisé (validé côté serveur contre `AUTHORIZED_NETWORKS`), adresses exclues.
- Méthodes (ARP, ICMP, TCP, SNMP, LLDP/CDP, DHCP/MAC) - seules celles réellement disponibles sont cochables.
- Intensité : timeout, sondes simultanées (plafonné par le Resource Manager).
- Boutons Démarrer / Annuler, progression (hôtes traités, courant, horodatage), historique des jobs.

### B. Équipements découverts
Table filtrable : IP · MAC · nom · constructeur · type · OS · joignable · services · protocole de gestion · statut de connexion · dernière vue · actions (détails, configurer, tester, ajouter à l'inventaire, exclure, preuves, topologie).

### C. Détail d'un équipement
9 onglets : Vue d'ensemble · Interfaces · Services · Connexions · Configuration · Vulnérabilités · Supervision · Audit de sécurité · Historique.

### D. Configuration de connexion
Protocole sélectionné → **seuls les champs pertinents** apparaissent (SSH : utilisateur/port/clé ; SNMPv3 : user/niveau auth+priv ; HTTPS : URL/jeton/certificat ; WinRM : domaine/compte/transport). Jamais de mot de passe demandé si le protocole n'en a pas besoin.

### E. Tableau de bord inventaire
Total découverts · connus · inconnus · en ligne · injoignables · gérés · sans accès de gestion · avec findings.
**Statuts distincts** : découvert ≠ identifié ≠ joignable ≠ authentifié ≠ géré (chacun affiché séparément).

## 5. Modèle de données

Réutilisation : `hosts` (asset), `services`, `topology_edges`, `scan_results`, `audit_logs`.

```python
# Extension de hosts (migration)
hosts += identification_status ("unknown"|"identified"|"uncertain"),
         confidence Float nullable,
         management_status ("unmanaged"|"reachable"|"authenticated"|"managed"),
         vendor_source String nullable

class NetworkDiscoveryJob(TimestampMixin, Base):
    __tablename__ = "network_discovery_jobs"
    id, target_cidr, interface, methods JSON, exclusions JSON, max_concurrency,
    timeout_ms, status ("queued"|"running"|"completed"|"cancelled"|"failed"),
    progress JSON, started_at, finished_at, requested_by, error

class DeviceObservation(Base):
    __tablename__ = "device_observations"
    id, host_id FK, source ("arp"|"icmp"|"tcp"|"snmp"|"lldp"|"cdp"|"dhcp"|"mac_table"),
    observed_at, data JSON, confidence, job_id FK nullable

class DeviceInterface(TimestampMixin, Base):
    __tablename__ = "device_interfaces"
    id, host_id FK, name, mac, ip_addresses JSON, vlan nullable, speed, status, source, last_seen

class DeviceConnection(TimestampMixin, Base):
    __tablename__ = "device_connections"
    id, host_id FK, protocol ("ssh"|"snmp_v3"|"https_rest"|"winrm"|"wmi"),
    credential_ref FK nullable, config JSON (host/port/user/base_url - jamais de secret),
    status ("untested"|"reachable"|"authenticated"|"failed"|"managed"), last_test_at, last_error

class CredentialStore(TimestampMixin, Base):
    __tablename__ = "credential_store"
    id, name, kind, encrypted_payload Text (Fernet), created_by
    # seul le token chiffré est stocké ; jamais renvoyé

class DeviceDiscoverySource(Base):
    __tablename__ = "device_discovery_sources"
    id, host_id FK, source, first_observed_at, last_observed_at, observations_count

class DeviceIdentificationHistory(Base):
    __tablename__ = "device_identification_history"
    id, host_id FK, identified_at, device_type, os_guess, vendor, confidence, evidence JSON, actor
```

Déduplication : `hosts.ip` unique + fusion par MAC quand connue ; `device_observations` conserve l'historique ; `first_seen`/`last_seen` conservés.

## 6. Spécification API (adaptée aux conventions existantes)

| Méthode | Chemin demandé | Proposition réelle | Permission |
|---|---|---|---|
| POST | /discovery/start | `/api/v1/discovery/start` {cidr, interface?, methods, exclusions?, timeout_ms?, max_concurrency?} → job | discover |
| GET | /discovery/jobs | `/api/v1/discovery/jobs` | read |
| GET | /discovery/jobs/{id} | idem (progression) | read |
| POST | /discovery/jobs/{id}/cancel | idem | discover |
| GET | /discovery/devices | `/api/v1/discovery/devices` (inventaire enrichi) | read |
| GET | /discovery/devices/{id} | `/api/v1/discovery/devices/{host_id}` | read |
| POST | /discovery/devices/{id}/identify | idem (relance l'identification) | discover |
| POST | /equipment/{id}/connections | idem (crée un profil, secret → credential_store) | configure |
| POST | /equipment/{id}/connections/test | idem | configure |
| GET | /equipment/{id}/connections | idem | read |
| DELETE | /equipment/{id}/connections/{conn_id} | idem | configure |
| GET | /equipment/{id}/interfaces | idem | read |
| GET | /equipment/{id}/services | réutilise `/hosts/{id}` (services inclus) + alias | read |
| GET | /equipment/{id}/configuration | réutilise `/backups/hosts/{id}/versions` | backup |

Compatibilité : `GET /equipment/options` et `POST /equipment/onboard` restent fonctionnels (dépréciation documentée, pas de suppression).

Permissions proposées : nouvelle permission `discover` (active discovery) attribuée à operator et admin ; l'inventaire passif reste `read`. Les changements de configuration restent `configure` + approbation.

## 7. Contrats des adaptateurs

```python
class AdapterCapability(str, Enum):
    INFO = "get_device_info"; INTERFACES = "get_interfaces"; STATUS = "get_system_status"
    CONFIG = "collect_configuration"; TEST = "test_connection"

class BaseDeviceAdapter(ABC):
    protocol: str
    capabilities: set[AdapterCapability]

    def connect(self) -> None: ...
    def authenticate(self) -> None: ...
    def test_connection(self) -> dict:      # jamais réussir sans avoir réellement parlé au device
    def get_device_info(self) -> dict: ...  # seulement si déclaré
    def get_interfaces(self) -> list: ...
    def get_system_status(self) -> dict: ...
    def collect_configuration(self) -> dict: ...
    def disconnect(self) -> None: ...
    def health_check(self) -> dict: ...
```

| Adaptateur | Réalité aujourd'hui | Implémentation prévue |
|---|---|---|
| SSH | ✅ OpenSSH CLI + adaptateurs constructeurs | encapsule l'existant (`BackupService`/`ssh_config_read`), vérification de host key |
| SNMPv3 | ⚠️ v2c via `snmpget` | étendre avec `-v3 -l authPriv -u ... -a/-A/-x/-X` (identifiants depuis le store), refus si net-snmp absent |
| HTTPS/REST | ❌ | `httpx` avec `verify=True`, jeton Bearer, opérations lecture seule, adaptateurs constructeurs déclarés |
| WinRM | ❌ | dépendance `pywinrm` optionnelle : déclaré indisponible si absente |
| WMI | ❌ | non supporté nativement sous Linux sans dépendance lourde : déclaré indisponible |

Chaque adaptateur déclare ses capacités : une opération non supportée renvoie `unavailable` avec la raison, jamais un faux succès.

## 8. Modèle de sécurité

- **Périmètre** : chaque job et chaque sonde vérifient `AUTHORIZED_NETWORKS` côté serveur ; exclusions respectées.
- **Autorisation explicite** : découverte active = permission `discover` ; inventaire passif = `read`.
- **Outils** : liste blanche existante (`arp-scan`, `netdiscover`, `fping`, `nmap`, `snmp`, `local_tcp_probe`, `ssh_config_read`), validation stricte des arguments, `shell=False`, timeouts, limites.
- **Concurrence** : sémaphore du Resource Manager ; annulation coopérative entre hôtes.
- **Identifiants** : stockés chiffrés (Fernet existant), référencés par id, jamais renvoyés par l'API ni journalisés ; host-key SSH et certificat TLS vérifiés (`verify=True`).
- **Interdits** : force brute d'identifiants, devinette de communautés SNMP, commande générée par un LLM, modification de configuration hors workflow approuvé (sauvegarde + approbation + rollback existants).
- **Audit** : chaque job, test de connexion, ajout/suppression d'identifiant est journalisé (sans secret).
- **Contenus externes** (bannières, réponses SNMP/REST) : traités comme données, bornés, jamais comme instructions.

## 9. Feuille de route

| Phase | Contenu | Critères d'acceptation |
|---|---|---|
| 0 | Ce document | Validé par vous |
| 1 | Modèles + migration + API de jobs (start/status/cancel) + permission `discover` | Jobs persistés, annulation effective, refus hors périmètre, RBAC testé |
| 2 | Moteur de découverte multi-sources (ARP/ICMP/TCP) fusionné avec observations | Observations datées par source, déduplication, tests sur services locaux réels |
| 3 | Identification (type/OS/constructeur, confiance, statut) | Équipement inconnu reste UNKNOWN, preuve conservée |
| 4 | Inventaire UI (tableau + filtres + statuts distincts + dashboard) | Statuts non confondus, données réelles uniquement |
| 5 | Adaptateurs SSH et SNMPv3 + store d'identifiants chiffré | SSH existant migré sans régression, secret jamais renvoyé, test de connexion honnête |
| 6 | SNMPv3 réel + HTTPS/REST + WinRM/WMI (déclarés si absents) | Capacités déclarées, refus explicites si outils absents |
| 7 | UI configuration de connexion | Champs par protocole, aucun mot de passe inutile |
| 8 | Page détail 9 onglets | Chaque onglet alimenté par des données réelles |
| 9 | Intégrations topologie / vulnérabilités / supervision / assistant IA | Liens sourcés avec confiance, réponses IA sans invention |
| 10 | Tests complets, sécurité, performance | Suite complète verte, audit plateforme sans critique |

## 10. Fichiers concernés

À modifier : `backend/database/models.py`, `backend/api/routers/equipment.py`, `backend/api/app.py`, `backend/api/schemas.py`, `backend/security/rbac.py` (permission `discover`), `backend/scanners/discovery.py`, `backend/tools/monitoring/snmp.py`, `frontend/src/components/EquipmentOnboarding.tsx`, `frontend/src/types.ts`, `frontend/src/App.tsx`, `tests/…`.

À créer : `backend/discovery/{engine,jobs,identification,merge}.py`, `backend/equipment/{adapters/base.py, adapters/ssh.py, adapters/snmp_v3.py, adapters/https_rest.py, adapters/winrm.py, credentials.py, service.py}`, `backend/api/routers/discovery.py`, migration Alembic, tests dédiés, `frontend/src/components/equipment/…`.

## 11. Risques de migration

| Risque | Gravité | Mitigation |
|---|---|---|
| Régression de l'onboarding SSH existant | haute | adapter SSH en encapsulant l'existant ; tests existants conservés |
| Identifiants en clair | critique | store chiffré, références uniquement, revue de code |
| Découverte hors périmètre | critique | vérification côté serveur + tests de refus |
| Duplication d'inventaire | moyenne | extension de `hosts`, pas de table parallèle |
| Charge RAM pendant la découverte | moyenne | concurrence plafonnée, pagination, timeouts courts |
| Migration de colonnes sur `hosts` | moyenne | Alembic + copie de sauvegarde + `server_default` |
| Faux « géré » sans authentification | haute | statuts stricts (reachable ≠ authenticated ≠ managed) |
| Dépendances optionnelles (pywinrm…) | faible | déclaration d'indisponibilité honnête |

## Décision attendue
Validez l'architecture, le modèle de données, les contrats d'adaptateurs et l'ordre des phases pour que je démarre la Phase 1 (jobs de découverte + migration + permission `discover`).
