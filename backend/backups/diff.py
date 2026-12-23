"""Configuration diff, anomaly detection and weak-setting audit."""

from __future__ import annotations

import difflib
import re
from typing import Any

from backend.backups.adapters import get_adapter


ANOMALY_EXPLANATIONS: dict[str, dict[str, str]] = {
    "privileged_account_change": {
        "explication": "Un compte privilégié (admin/root/enable) a été créé ou modifié dans la configuration.",
        "risque": "Accès administrateur non maîtrisé à l'équipement.",
        "recommandation": "Identifier l'auteur du changement via le journal, désactiver le compte s'il n'est pas justifié.",
    },
    "permissive_firewall_rule": {
        "explication": "Une règle de filtrage très permissive (any/any ou 0.0.0.0/0) a été ajoutée.",
        "risque": "Exposition de l'équipement ou du réseau à des flux non filtrés.",
        "recommandation": "Restreindre la règle aux sources et services strictement nécessaires.",
    },
    "snmp_community_change": {
        "explication": "La communauté SNMP a été modifiée ou ajoutée.",
        "risque": "Interrogation ou modification non authentifiée via SNMP v1/v2c en clair.",
        "recommandation": "Migrer vers SNMPv3 (authPriv) et supprimer les communautés par défaut.",
    },
    "security_hardening_removed": {
        "explication": "Un réglage de durcissement (chiffrement des mots de passe, SSHv2, journalisation, NTP) a été retiré.",
        "risque": "Régression de sécurité silencieuse.",
        "recommandation": "Rétablir le réglage immédiatement ou justifier formellement sa suppression.",
    },
    "cleartext_protocol_enabled": {
        "explication": "Un protocole en clair (Telnet) a été activé.",
        "risque": "Interception d'identifiants et de commandes en clair.",
        "recommandation": "Désactiver Telnet au profit de SSHv2.",
    },
    "security_rule_removed": {
        "explication": "Une règle de sécurité (deny/ACL/firewall) a été supprimée.",
        "risque": "Ouverture involontaire d'un chemin d'accès.",
        "recommandation": "Confirmer la suppression avec le responsable réseau, restaurer si non justifiée.",
    },
}


def explain_anomalies(anomalies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach a French explanation, risk and recommendation to each detected anomaly."""
    out = []
    for anomaly in anomalies or []:
        info = ANOMALY_EXPLANATIONS.get(
            anomaly.get("type", ""),
            {
                "explication": "Changement de configuration inhabituel détecté par le différentiel.",
                "risque": "À évaluer par un analyste.",
                "recommandation": "Revoir le différentiel et vérifier l'équipement.",
            },
        )
        out.append({**anomaly, **info})
    return out


def compare_configs(before: str, after: str, vendor: str = "generic") -> dict[str, Any]:
    before_lines = before.splitlines()
    after_lines = after.splitlines()
    diff_lines = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile="previous",
            tofile="current",
            lineterm="",
            n=2,
        )
    )
    added = [l[1:] for l in diff_lines if l.startswith("+") and not l.startswith("+++")]
    removed = [l[1:] for l in diff_lines if l.startswith("-") and not l.startswith("---")]
    anomalies: list[dict[str, Any]] = []

    for line in added:
        low = line.lower()
        if re.search(r"\b(enable|admin|root|privilege 15)\b", low) and re.search(r"\b(password|secret|user)\b", low):
            anomalies.append({"type": "privileged_account_change", "line": line[:300], "severity": "high"})
        if re.search(r"permit\s+(ip|tcp|udp)\s+any\s+any|0\.0\.0\.0\s+0\.0\.0\.0", low):
            anomalies.append({"type": "permissive_firewall_rule", "line": line[:300], "severity": "high"})
        if re.search(r"snmp-server community|snmp community", low):
            anomalies.append({"type": "snmp_community_change", "line": line[:300], "severity": "medium"})
        if re.search(r"no\s+(service password-encryption|ip ssh version 2|logging|ntp)", low):
            anomalies.append({"type": "security_hardening_removed", "line": line[:300], "severity": "high"})
        if re.search(r"\bpermit\s+telnet\b|telnet-server enabled|services telnet", low):
            anomalies.append({"type": "cleartext_protocol_enabled", "line": line[:300], "severity": "high"})
    for line in removed:
        low = line.lower()
        if re.search(r"deny|access-list|firewall|drop", low):
            anomalies.append({"type": "security_rule_removed", "line": line[:300], "severity": "high"})

    return {
        "unified_diff": "\n".join(diff_lines)[:200_000],
        "added_lines": len(added),
        "removed_lines": len(removed),
        "anomalies": anomalies[:50],
        "vendor": vendor,
        "identical": before == after,
    }


def audit_config_security(config_text: str, vendor: str = "generic") -> list[dict[str, Any]]:
    adapter = get_adapter(vendor)
    findings: list[dict[str, Any]] = []
    for idx, pattern in enumerate(adapter.security_patterns):
        for match in re.finditer(pattern, config_text, re.MULTILINE):
            snippet = match.group(0).strip()[:300]
            # Never echo full secret material; keep only the matched directive name
            safe_snippet = re.sub(r"(password|secret|community)\s+\S+", r"\1 <redacted>", snippet, flags=re.IGNORECASE)
            findings.append(
                {
                    "rule": f"{adapter.vendor}_weak_{idx + 1}",
                    "severity": "high" if any(k in safe_snippet.lower() for k in ("any any", "telnet", "root", "no login", "protocol 1", "version=1")) else "medium",
                    "detail": safe_snippet,
                    "evidence": {"vendor": adapter.vendor, "line_number": config_text[: match.start()].count("\n") + 1},
                }
            )
    for idx, (pattern, severity, label) in enumerate(adapter.required_settings):
        if not re.search(pattern, config_text, re.MULTILINE):
            findings.append(
                {
                    "rule": f"{adapter.vendor}_missing_{idx + 1}",
                    "severity": severity,
                    "detail": f"Paramètre de durcissement absent : {label}",
                    "evidence": {"vendor": adapter.vendor, "check": "absence", "expected": pattern[:120]},
                }
            )
    return findings[:100]
