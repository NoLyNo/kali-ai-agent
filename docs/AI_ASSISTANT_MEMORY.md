# AI ASSISTANT MEMORY

> Phase 0 : audit des mémoires existantes et plan des quatre couches demandées.

## Ce qui existe déjà

| Couche demandée | Implémentation réelle | Fichier / table |
|---|---|---|
| Conversation Memory | historique borné par conversation (6 messages / 2400 caractères injectés), persisté | `conversation_messages` + `backend/knowledge/memory.py` |
| User Preference Memory | **absent** | à créer (`user_preferences`) |
| Infrastructure Memory | compteurs réels (hôtes, missions, incidents, findings, alertes, sauvegardes) + inventaire/topologie/configs en base | `operational_memory()` + tables existantes |
| Security Knowledge Memory | base documentaire RAG + incidents + MITRE | `knowledge_documents`, `knowledge_chunks`, `security_incidents` |

## Architecture cible des quatre couches

```mermaid
flowchart LR
  Q[Demande] --> CM[Conversation Memory<br/>bornée, par utilisateur]
  Q --> PM[Preference Memory<br/>mode, format, langue, fournisseur préféré]
  Q --> IM[Infrastructure Memory<br/>inventaire daté + dernier état]
  Q --> SM[Security Knowledge Memory<br/>RAG + incidents + ATT&CK]
  CM & PM & IM & SM --> CX[Context Manager<br/>sélection bornée pour la demande]
```

### 1. Conversation Memory
- Réutilise la table existante (aucune duplication).
- Ajouts : suppression contrôlée (`DELETE /assistant/conversations/{id}`, droit admin ou propriétaire), limite de taille par message déjà en place.
- Portée : un utilisateur ne lit que ses conversations (contrôle d'accès à ajouter en Phase 7).

### 2. User Preference Memory (nouveau)
```sql
user_preferences(id, user_id, key, value JSON, updated_at)  -- mode, format préféré, provider, langue
```
- Lecture/écriture via l'API, jamais utilisée pour élargir des permissions.

### 3. Infrastructure Memory
- Données déjà datées : `hosts.last_seen/first_seen`, `services.created_at`, `monitor_samples.created_at`, `config_backups.created_at`.
- Règle : **une information ancienne n'est jamais présentée comme l'état actuel** ; toute valeur dynamique restitue sa date de collecte et son âge.

### 4. Security Knowledge Memory
- RAG lexical existant + documents de sécurité ingérés.
- Les incidents et rapports restent en base relationnelle (pas d'embedding en permanence).

## Rétention, suppression et traçabilité
- Suppression d'une conversation : suppression de ses messages (cascade contrôlée), audit de l'action.
- Contrôle des accès : admin (tout) · utilisateur (ses conversations).
- Provenance : chaque réponse IA liste ses sources ; chaque donnée d'infrastructure garde sa date de collecte.
- Aucun secret n'entre en mémoire : les clés ne sont jamais stockées en clair.

## Memory 8 Go
- Aucun modèle d'embedding chargé en permanence.
- Historique récupéré sélectivement (borné par nombre et taille).
- Pas de cache illimité : les tables servent de stockage, le contexte est reconstruit à la demande.
