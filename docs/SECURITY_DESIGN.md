# SECURITY DESIGN

## Principes
- **Passif par défaut** : `OPERATION_MODE=observation`, `PASSIVE_ONLY=true`.
- **Périmètre strict** : toute cible est vérifiée contre `AUTHORIZED_NETWORKS` (env) et les plages validées en base, côté serveur, avant exécution.
- **Aucune fonctionnalité fictive** : un outil absent est déclaré indisponible avec sa raison.
- **Moindre privilège** et approbation humaine pour toute action sensible (restauration, blocage, remédiation).

## Authentification et sessions
- Mots de passe : Argon2.
- JWT HS256 signés avec `JWT_SECRET` ; **refus de démarrer** si le secret est un exemple ou fait moins de 32 caractères.
- Sessions révocables en base (`SessionToken`), purge au démarrage, déconnexion explicite.
- **MFA TOTP** (RFC 6238, stdlib) : `/auth/mfa/setup|enable|disable`, étape `/auth/mfa/verify` avec jeton court `scope=mfa`. Secret chiffré Fernet, affiché une seule fois.
- **Limitation** : 5 échecs / 5 min par utilisateur+IP sur la connexion et sur la vérification MFA (HTTP 429).
- Politique de mots de passe : 12 caractères minimum, lettre + chiffre ; mot de passe bootstrap refusé s'il est trop court.

## Autorisation
- RBAC : viewer (lecture), analyst (+scan/analyse/rapport), operator (+sauvegarde/supervision), admin (+gestion utilisateurs/réseaux/approbations/configuration).
- Chaque routeur applique `require_permission(...)`.

## Gestion des secrets
- Aucun secret dans le code. `.env` (ignoré par git) ; clés IA et MFA chiffrées en base et **jamais renvoyées** par l'API.
- Sauvegardes et clés IA chiffrées via Fernet ; clé locale `data/.backup.key` en 0600 (POSIX).

## Exécution contrôlée des outils
Liste blanche → validation déclarative des arguments → vérification du périmètre → vérification des permissions → interrupteur admin → porte de ressources → `subprocess.run(shell=False)` avec timeout et limites CPU/RAM → journalisation `ToolInvocation`.

## Journal d'audit
Table append-only `AuditLog` (acteur, action, cible, résultat, détails) ; aucune API de modification ou suppression.

## Défense en profondeur
- En-têtes HTTP : `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, CSP stricte (hors Swagger UI).
- Jeton WebSocket transmis par sous-protocole, plus dans l'URL.
- Erreurs uniformes sans fuite d'information sensible ; handler de validation 422 robuste.
- Audit interne de la plateforme : `GET /api/v1/platform/security-audit` (12 contrôles, preuves, gravité).
