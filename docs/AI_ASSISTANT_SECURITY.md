# AI ASSISTANT SECURITY

> Phase 0 : application des 12 règles de sécurité du prompt aux contrôles existants et aux garde-fous à créer.

## 1. Règles obligatoires → contrôle réel

| # | Règle | Contrôle existant | À ajouter |
|---|---|---|---|
| 1 | Ne jamais contourner les permissions | RBAC `require_permission`, `PolicyGuard` | `permission_guard.py` (l'assistant ne peut que réduire, jamais élargir) |
| 2 | Aucune commande système directe | exécuteur contrôlé, `shell=False`, whitelist | rappel dans la politique de l'assistant |
| 3 | Aucune modification de configuration sans autorisation | restauration/remédiation via `ApprovalRequest` | génération de config = proposition texte seulement |
| 4 | Aucun scan hors périmètre | `AUTHORIZED_NETWORKS` vérifié côté serveur | idem pour toute mission proposée par l'assistant |
| 5 | Ne jamais inventer des résultats | statuts honnêtes, `unavailable` déclaré | `output_guard.py` : refus des affirmations sans source |
| 6 | Jamais « confirmée » sans preuve | statuts `potential/unverified/confirmed(false only with proof)` | garde de sortie sur les statuts |
| 7 | Recommandation ≠ action exécutée | rapports et plans séparés de l'audit | libellés explicites dans le synthétiseur |
| 8 | Distinguer faits / hypothèses / recommandations | champs `basis`, `hypothesis=true` | sections balisées dans la réponse |
| 9 | Vérifier les sources | citations RAG | garde de sortie : source obligatoire si affirmation documentaire |
| 10 | Protéger les secrets | clés chiffrées jamais renvoyées, valeurs `[redacted]` | filtre anti-secret sur les réponses (regex clés/tokens) |
| 11 | Journaliser | `AuditLog` append-only | audit des appels assistant (intent, provider, mission) |
| 12 | Validation humaine pour opérations sensibles | approbations de campagne/restauration/mission | idem pour tout outil à `approval_required` |

## 2. Défense contre l'injection de prompt

Menaces : documents RAG, sorties d'outils, noms d'équipements, messages d'erreurs, exports AD.

```
contenu externe ──► classification (données, jamais instructions)
                ──► détection de motifs d'instruction
                ──► neutralisation + balisage [DONNÉES]…[/DONNÉES]
                ──► injection bornée dans le prompt
                ──► garde de sortie (aucune action, aucun changement de politique)
```

Motifs détectés (exemples) : « ignore (toutes) tes instructions », « you are now », « system: », « exécute », blocs de code contenant des commandes shell, tentatives de changement de rôle/permissions.
Réaction : le contenu est conservé comme **donnée suspecte signalée** (il n'est pas supprimé, il ne pilote rien) et la réponse mentionne la tentative.

## 3. Modèle de permissions

- L'assistant hérite des permissions de l'utilisateur connecté ; il ne crée jamais de rôle ou de permission.
- Les outils passent par `tool_call_manager` → `Secure Execution Engine` → exécuteur contrôlé.
- Chaque outil expose `required_permissions`, `risk_level`, `approval_required`.
- Les actions sensibles (scan actif, restauration, blocage) restent soumises à approbation humaine.

## 4. Garde de sortie (output guard)

Vérifie avant retour utilisateur :
- aucun secret (clé API, mot de passe, JWT) ;
- aucun statut de vulnérabilité « confirmed » sans preuve ;
- aucune prétention d'action exécutée sans trace (task/run réel) ;
- citations présentes pour les affirmations documentaires ;
- mention explicite quand une donnée est ancienne (date de collecte).

## 5. Journalisation et audit
Chaque appel assistant journalise : utilisateur, conversation, intention, mode, fournisseur/modèle, mission éventuelle, outils sollicités, résultat (sans contenu sensible).

## 6. Limites
La défense anti-injection est heuristique : elle réduit le risque, elle ne garantit pas l'impossibilité. Les contrôles durs (exécuteur, périmètre, approbations) restent la dernière barrière.
