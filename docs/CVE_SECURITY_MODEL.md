# CVE SECURITY MODEL

Application des règles de sécurité du plan CVE aux contrôles réels déjà présents.

## Règles → contrôles

| Règle | Contrôle existant | À ajouter |
|---|---|---|
| Aucun scan hors périmètre | `AUTHORIZED_NETWORKS` vérifié côté serveur, `PolicyGuard` | vérification dès la création d'un plan de scan |
| Aucun test intrusif sans autorisation | validateurs d'outils, modes, approbations | red team CVE uniquement via campagnes approuvées |
| Aucune modification automatique non approuvée | restaurations/remédiations via `ApprovalRequest` | plan de remédiation avec approbation obligatoire |
| Aucun résultat inventé | statuts honnêtes, `unavailable` déclaré | tests explicites sur les sources indisponibles |
| Aucune CVE confirmée sans preuve | `confirmed` exige `verified_exploit` + KEV | preuves structurées + promotion journalisée |
| Protection des clés API | clés chiffrées, jamais renvoyées | même règle pour NVD/OSV |
| Validation des données externes | `validate_cve_id`, JSON borné | validation de tous les champs des sources, taille maximale, interactions documentaires balisées |
| Défense contre l'injection de prompt | `prompt_guard` sur les extraits RAG | baliser aussi les descriptions CVE et bulletins avant injection dans l'IA |
| Journalisation | `AuditLog` append-only | audit des synchros, imports, décisions, plans |
| Contrôle des permissions | RBAC par routeur | permissions par endpoint CVE/remédiation |
| Limitation des ressources | Resource Manager, sortie LLM bornée | pagination, cache, pas de téléchargement massif |
| Résultats malveillants de sources externes | contenus traités comme données | rejet des champs surdimensionnés, échappement, pas d'exécution |

## Modèle de menace

| Menace | Exemple | Mitigation |
|---|---|---|
| Empoisonnement de données CVE | bulletin contenant une instruction de prompt | contenu balisé comme donnée, jamais d'action issue d'un document |
| Faux positif transformé en correctif | version approximative → plan destructif | statut POTENTIAL, approbation humaine, sauvegarde + rollback |
| Injection de commande via correctif | CVE avec « commande » piégée | aucune commande LLM, source vérifiée, exécuteur à liste blanche |
| Fuite de clé NVD | clé en logs | en-tête uniquement, jamais journalisée |
| Déni de service par API CVE | JSON énorme | taille maximale, troncature, pagination |
| Abus de permissions | viewer lançant un scan | `require_permission` + tests RBAC |

## Approbations requises

- Création de plan de remédiation : `analyze`.
- Approbation/exécution : `approve` + trace humaine.
- Restauration de configuration : flux existant (fichier vérifié par hash).
- Aucun plan n'est exécutable sans sauvegarde préalable et procédure de retour arrière.
