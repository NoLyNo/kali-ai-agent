"""Phase 1 - Security audit of the platform itself.

Checks authentication, RBAC, secrets, argument validation, dependencies and the
audit log. Every check returns a severity, a status and a verifiable proof.
Secrets are never included in the output - only their length/class.
"""

from __future__ import annotations

import importlib.metadata as md
import inspect
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import DATA_DIR, PROJECT_ROOT, get_settings, jwt_secret_issue
from backend.database.models import AuditLog, SessionToken, User

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Minimum supported versions (mirrors requirements.txt ranges).
MINIMUMS: dict[str, tuple[int, ...]] = {
    "fastapi": (0, 115),
    "sqlalchemy": (2, 0),
    "cryptography": (43, 0),
    "pyjwt": (2, 9),
    "pydantic": (2, 9),
    "httpx": (0, 27),
    "jinja2": (3, 1),
    "reportlab": (4, 2),
    "psutil": (6, 0),
    "pyyaml": (6, 0),
}


def _version_tuple(value: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", value or "")
    return tuple(int(p) for p in parts[:3])


def _check(checks: list[dict[str, Any]], check_id: str, title: str, severity: str, status: str, proof: str, remediation: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "title": title,
            "severity": severity,
            "status": status,  # pass | warn | fail
            "proof": proof,
            "remediation": remediation,
        }
    )


def _dependencies(checks: list[dict[str, Any]]) -> None:
    outdated: list[str] = []
    missing: list[str] = []
    for package, minimum in MINIMUMS.items():
        try:
            installed = md.version(package)
        except md.PackageNotFoundError:
            missing.append(package)
            continue
        if _version_tuple(installed) < minimum:
            outdated.append(f"{package} {installed} < {'.'.join(map(str, minimum))}")
    if missing:
        _check(checks, "DEPS_MISSING", "Dépendances requises absentes", "high", "fail", ", ".join(missing), "pip install -r requirements.txt")
    if outdated:
        _check(checks, "DEPS_OUTDATED", "Dépendances sous la version minimale supportée", "medium", "warn", "; ".join(outdated), "pip install -U -r requirements.txt")
    if not missing and not outdated:
        _check(checks, "DEPS_OK", "Dépendances conformes aux versions minimales", "info", "pass", f"{len(MINIMUMS)} paquets vérifiés (versions installées ≥ minimums de requirements.txt)")


def _secrets(checks: list[dict[str, Any]]) -> None:
    settings = get_settings()
    issue = jwt_secret_issue(settings.jwt_secret)
    if issue:
        _check(checks, "JWT_SECRET", "Secret JWT faible ou d'exemple", "critical", "fail", f"{issue} (valeur jamais affichée ; longueur={len(settings.jwt_secret)})", "python -c \"import secrets; print(secrets.token_urlsafe(48))\" puis JWT_SECRET=... dans .env")
    else:
        _check(checks, "JWT_SECRET", "Secret JWT conforme", "info", "pass", f"Longueur {len(settings.jwt_secret)}, pas de marqueur d'exemple (valeur non affichée)")

    key_file = DATA_DIR / ".backup.key"
    if settings.backup_encryption_key.strip():
        _check(checks, "BACKUP_KEY", "Clé de chiffrement des sauvegardes fournie par l'environnement", "info", "pass", "BACKUP_ENCRYPTION_KEY définie (valeur non affichée)")
    elif key_file.exists():
        mode = oct(key_file.stat().st_mode & 0o777)
        readable = os.name != "nt" and (key_file.stat().st_mode & 0o077) != 0
        _check(checks, "BACKUP_KEY", "Clé de chiffrement locale des sauvegardes", "medium" if readable else "info", "warn" if readable else "pass", f"Fichier présent (permissions {mode if os.name != 'nt' else 'ACL Windows'})", "chmod 600 data/.backup.key" if readable else "")
    else:
        _check(checks, "BACKUP_KEY", "Aucune clé de chiffrement encore générée", "info", "warn", "Aucune sauvegarde chiffrée effectuée pour l'instant", "Elle sera créée automatiquement à la première sauvegarde")

    env_file = PROJECT_ROOT / ".env"
    if env_file.exists() and os.name != "nt":
        mode = env_file.stat().st_mode & 0o777
        too_open = mode & 0o077
        _check(checks, "ENV_FILE", "Permissions du fichier .env", "high" if too_open else "info", "warn" if too_open else "pass", f".env permissions {oct(mode)}", "chmod 600 .env" if too_open else "")


def _auth_rbac(db: Session, checks: list[dict[str, Any]]) -> None:
    users = db.query(User).all()
    admins = [u for u in users if u.role == "admin" and u.is_active]
    inactive = [u for u in users if not u.is_active]
    if not admins:
        _check(checks, "ADMIN", "Aucun administrateur actif", "critical", "fail", f"{len(users)} utilisateur(s), aucun admin actif", "Créer un admin via BOOTSTRAP_ADMIN_PASSWORD")
    elif len(admins) > 3:
        _check(checks, "ADMIN", "Comptes administrateurs nombreux", "low", "warn", f"{len(admins)} admins actifs", "Appliquer le moindre privilège")
    else:
        _check(checks, "ADMIN", "Comptes administrateurs", "info", "pass", f"{len(admins)} admin(s) actif(s), {len(users)} utilisateur(s), {len(inactive)} inactif(s)")

    from backend.security.rbac import PERMISSIONS

    matrix = {role: sorted(perms) for role, perms in PERMISSIONS.items()}
    manage_users = [role for role, perms in PERMISSIONS.items() if "manage_users" in perms]
    ok = manage_users == ["admin"]
    _check(checks, "RBAC", "Matrice RBAC", "info" if ok else "high", "pass" if ok else "warn", f"Rôles={sorted(matrix)} ; manage_users limité à {manage_users}", "" if ok else "Vérifier la matrice des permissions")

    now = datetime.now(timezone.utc)
    sessions = db.query(SessionToken).all()
    expired_active = 0
    for s in sessions:
        exp = s.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp and exp < now and not s.revoked:
            expired_active += 1
    if expired_active:
        _check(checks, "SESSIONS", "Sessions expirées non révoquées", "low", "warn", f"{expired_active}/{len(sessions)} jetons expirés encore actifs en base", "Purge périodique des jetons expirés")
    else:
        _check(checks, "SESSIONS", "Sessions", "info", "pass", f"{len(sessions)} jeton(s), aucun expiré non révoqué")


def _audit_log(db: Session, checks: list[dict[str, Any]]) -> None:
    count = db.query(AuditLog).count()
    latest = db.query(AuditLog).order_by(AuditLog.created_at.desc()).first()
    if count == 0:
        _check(checks, "AUDIT_LOG", "Journal d'audit vide", "medium", "warn", "Aucune entrée enregistrée", "Vérifier que les actions sont bien journalisées")
    else:
        _check(checks, "AUDIT_LOG", "Journal d'audit actif (append-only)", "info", "pass", f"{count} entrée(s), dernière : {latest.action if latest else 'n/a'} par {latest.actor if latest else 'n/a'}")


def _validation(checks: list[dict[str, Any]]) -> None:
    from backend.tools.registry import tool_registry

    specs = [tool_registry.get(name) for name in tool_registry.names()]
    total_rules = sum(len(s.args) for s in specs)
    # Every user-controllable argument must carry a validator callable.
    unvalidated = [f"{spec.name}.{name}" for spec in specs for name, rule in spec.args.items() if not callable(getattr(rule, "validator", None))]
    fixed_argv = [s.name for s in specs if not s.args]
    _check(
        checks,
        "ARG_VALIDATION",
        "Validation déclarative des arguments d'outils",
        "high" if unvalidated else "info",
        "warn" if unvalidated else "pass",
        (
            f"{len(specs)} outils en liste blanche ; {total_rules} règles d'arguments ; "
            f"arguments sans validateur : {unvalidated or 'aucun'} ; argv fixe (aucun argument utilisateur) : {len(fixed_argv)} outils"
        ),
        "Ajouter des ArgRule à chaque argument" if unvalidated else "",
    )

    # Static check: no shell execution anywhere in the backend source.
    offenders = []
    for path in (PROJECT_ROOT / "backend").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"shell\s*=\s*True", text):
            offenders.append(path.name)
    _check(
        checks,
        "NO_SHELL",
        "Aucune exécution shell",
        "critical" if offenders else "info",
        "fail" if offenders else "pass",
        f"Exécutions shell détectées (subprocess shell) : {offenders or 'aucune'}",
    )

    # Static check: no wildcard CORS.
    cors = []
    for path in (PROJECT_ROOT / "backend").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']", text):
            cors.append(path.name)
    _check(checks, "CORS", "CORS non permissif", "high" if cors else "info", "fail" if cors else "pass", f"Origines joker : {cors or 'aucune'}")


def _network_exposure(checks: list[dict[str, Any]]) -> None:
    settings = get_settings()
    exposed = settings.host not in {"127.0.0.1", "localhost", "::1"}
    _check(
        checks,
        "BIND",
        "Écoute réseau",
        "high" if exposed else "info",
        "warn" if exposed else "pass",
        f"HOST={settings.host} ; mode={settings.operation_mode} ; passif uniquement={settings.passive_only}",
        "Garder 127.0.0.1 sauf derrière un reverse proxy authentifié" if exposed else "",
    )
    authorized = [str(n) for n in settings.authorized_cidrs()]
    broad = [n for n in authorized if n.endswith("/0")]
    _check(checks, "SCOPE", "Périmètre autorisé", "high" if broad else "info", "warn" if broad else "pass", f"Réseaux autorisés : {authorized}", "Ne jamais autoriser 0.0.0.0/0" if broad else "")


def run_platform_audit(db: Session) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    _secrets(checks)
    _auth_rbac(db, checks)
    _audit_log(db, checks)
    _validation(checks)
    _dependencies(checks)
    _network_exposure(checks)

    counts = {sev: sum(1 for c in checks if c["severity"] == sev) for sev in SEVERITY_ORDER}
    if counts["critical"]:
        global_severity = "critical"
    elif counts["high"]:
        global_severity = "high"
    elif counts["medium"]:
        global_severity = "medium"
    elif counts["low"]:
        global_severity = "low"
    else:
        global_severity = "info"
    checks.sort(key=lambda c: SEVERITY_ORDER.index(c["severity"]))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "global_severity": global_severity,
        "counts": counts,
        "checks_total": len(checks),
        "checks": checks,
        "note": "Audit interne de la plateforme. Aucune valeur secrète n'est incluse : seules des preuves non sensibles (longueurs, classes, noms) sont affichées.",
    }
