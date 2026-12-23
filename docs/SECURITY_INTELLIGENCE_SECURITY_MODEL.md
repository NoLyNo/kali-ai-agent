# SECURITY INTELLIGENCE SECURITY MODEL

> Complète `CVE_SECURITY_MODEL.md` (règles déjà appliquées au moteur CVE) pour l'ensemble du module V2.

## Règles de gouvernance → contrôles

| Règle | Contrôle réel | Nouveauté V2 |
|---|---|---|
| Respect du périmètre autorisé | `AUTHORIZED_NETWORKS` vérifié côté serveur avant chaque opération et reprise | vérifié aussi pour SBOM/ASM/chemin/patch |
| Authentification | JWT + sessions révocables + MFA disponible | inchangé |
| RBAC | `require_permission` par routeur | nouvelles routes mappées |
| Validation des entrées | Pydantic + validateurs d'outils | parseurs SBOM bornés |
| Secrets | chiffrés, jamais renvoyés | inchangé |
| Journalisation | `AuditLog` append-only | actions SBOM/ASM/posture auditées |
| Protection des données | erreurs uniformes, champs tronqués | contenus externes balisés |
| Limitation des ressources | Resource Manager, pagination, cache | parsing SBOM borné |
| Approbation humaine | `ApprovalRequest` | plans de patch et labo |
| Sauvegarde préalable | `ConfigBackup` + hash | avant toute correction |
| Retour arrière | procédure de rollback vérifiée | plans de patch |
| Validation après correction | `VerificationResult` | posture mise à jour |

## Contenus externes non fiables
Documents, SBOM, descriptions CVE et bulletins sont traités comme **données** :
- balisage `[CONTENU EXTERNE …]` avant injection IA (`prompt_guard`) ;
- aucune instruction issue d'un document ne peut changer la politique, le mode ou les permissions ;
- champs bornés et échappés ; JSON validé ; aucun fichier écrit sur disque pour les uploads SBOM/rapports.

## Interdictions absolues
- Exécution de commande arbitraire générée par un LLM.
- Action intrusive sans autorisation explicite.
- Modification sensible sans validation humaine.
- Installation automatique de correctif.

## Modèle de menace spécifique

| Menace | Mitigation |
|---|---|
| SBOM malveillant (champs énormes, HTML/scripts) | troncature, validation, jamais rendu brut |
| Faux chemin d'attaque présenté comme réel | `hypothesis=true`, preuves listées |
| Score de posture trompeur | `null` si données absentes, couverture affichée |
| Correctif inventé | source officielle obligatoire, aucune commande générée |
| Labo utilisé contre la production | `LAB_MODE` + `LAB_NETWORKS` distincts, refus sinon |
| Graphe qui gonfle (DoS mémoire) | reconstruction à la demande, requêtes bornées |

## Tests de sécurité requis
Injection SQL (champs de recherche), injection de prompt (documents RAG/SBOM), upload surdimensionné, cible hors périmètre, RBAC viewer, secret absent des réponses, labo refusé sans configuration.
