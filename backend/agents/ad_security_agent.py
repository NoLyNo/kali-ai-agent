"""12. Active Directory Security Agent.

No AD tooling (BloodHound/NetExec/Impacket) is available on every host, so this
agent analyzes an inventory export supplied by the operator - real analysis of
real data, and an honest "unavailable" when no export is provided.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.agents.base import AgentMessage, BaseAgent
from backend.core.errors import ValidationError

MAX_ACCOUNTS = 5000


class ActiveDirectorySecurityAgent(BaseAgent):
    name = "ActiveDirectorySecurityAgent"
    actions = ("analyze_export",)
    required_permission = "analyze"

    def execute(self, db: Session, message: AgentMessage) -> dict[str, Any]:
        accounts = message.payload.get("accounts")
        if not accounts:
            return {
                "status": "unavailable",
                "reason": "Aucune export AD fournie et aucun outil AD (BloodHound/NetExec/Impacket) disponible sur cet hôte.",
                "expected_payload": {
                    "accounts": [
                        {
                            "username": "jdoe",
                            "enabled": True,
                            "admin": False,
                            "spn": False,
                            "kerberos_preauth": True,
                            "password_never_expires": False,
                            "last_logon_days": 12,
                            "password_age_days": 90,
                        }
                    ]
                },
            }
        if not isinstance(accounts, list) or len(accounts) > MAX_ACCOUNTS:
            raise ValidationError("accounts must be a list of at most 5000 objects", {"max": MAX_ACCOUNTS})

        findings: list[dict[str, Any]] = []

        def add(severity: str, title: str, users: list[str], recommendation: str) -> None:
            if users:
                findings.append({"severity": severity, "title": title, "count": len(users), "accounts": sorted(users)[:15], "recommendation": recommendation})

        enabled_admins = [a.get("username", "?") for a in accounts if a.get("admin") and a.get("enabled")]
        never_expires = [a.get("username", "?") for a in accounts if a.get("enabled") and a.get("password_never_expires")]
        dormant_admins = [a.get("username", "?") for a in accounts if a.get("admin") and a.get("enabled") and (a.get("last_logon_days") or 0) > 90]
        kerberoastable = [a.get("username", "?") for a in accounts if a.get("enabled") and a.get("spn")]
        asrep = [a.get("username", "?") for a in accounts if a.get("enabled") and a.get("kerberos_preauth") is False]
        old_passwords = [a.get("username", "?") for a in accounts if a.get("enabled") and (a.get("password_age_days") or 0) > 365]

        add("high", "Comptes administrateurs actifs", enabled_admins, "Limiter le nombre d'admins et utiliser des comptes à privilèges dédiés (PAW).")
        add("high", "Mots de passe d'administration sans expiration", never_expires, "Faire expirer ou gérer par coffre-fort de secrets.")
        add("medium", "Admins inactifs depuis > 90 jours", dormant_admins, "Désactiver les comptes administrateurs dormants.")
        add("high", "Comptes Kerberoastables (SPN)", kerberoastable, "Utiliser des mots de passe longs gérés ou gMSA pour les comptes à SPN.")
        add("critical", "Comptes AS-REP roastables (pré-auth désactivée)", asrep, "Réactiver la pré-authentification Kerberos.")
        add("medium", "Mots de passe de plus d'un an", old_passwords, "Politique de rotation ou mots de passe longs gérés.")

        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: severity_rank.get(f["severity"], 9))
        return {
            "status": "ok",
            "accounts_analyzed": len(accounts),
            "findings": findings,
            "source": "export fourni par l'opérateur (analyse locale, aucun contact avec le contrôleur de domaine)",
        }
