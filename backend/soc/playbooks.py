"""Incident response playbooks: documented, human-executed procedures.

Commands shown are EXAMPLES for the responder, never executed by the platform.
Any sensitive action (blocking a host, changing a firewall) requires human approval.
"""

from __future__ import annotations

from typing import Any

from backend.database.models import SecurityIncident

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "ssh_bruteforce": {
        "title": "Force brute SSH / compromission d'identifiants",
        "trigger": "Détection E001 (échecs massifs) ou E003 (succès après échecs)",
        "severity_hint": "high",
        "steps": [
            {"step": 1, "action": "Qualifier : vérifier l'IP source et l'utilisateur ciblé dans les événements.", "example": "", "approval_required": False},
            {"step": 2, "action": "Si E003 : considérer le compte comme compromis, révoquer ses sessions.", "example": "sudo pkill -u <utilisateur>", "approval_required": False},
            {"step": 3, "action": "Bloquer l'IP source après approbation (pare-feu).", "example": "sudo ufw deny from <IP>", "approval_required": True},
            {"step": 4, "action": "Forcer un changement de mot de passe et vérifier les clés autorisées.", "example": "cat ~/.ssh/authorized_keys", "approval_required": False},
            {"step": 5, "action": "Chercher des traces de persistance (cron, services, clés ajoutées).", "example": "crontab -l; systemctl list-units --state=running", "approval_required": False},
            {"step": 6, "action": "Documenter la résolution et clôturer l'incident avec preuves.", "example": "", "approval_required": False},
        ],
    },
    "sudo_abuse": {
        "title": "Élévation de privilèges suspecte (sudo)",
        "trigger": "Détection E002 (échecs sudo répétés)",
        "severity_hint": "medium",
        "steps": [
            {"step": 1, "action": "Identifier l'utilisateur et l'hôte concernés dans la chronologie.", "example": "", "approval_required": False},
            {"step": 2, "action": "Vérifier les commandes tentées dans les journaux.", "example": "sudo journalctl -t sudo -n 50", "approval_required": False},
            {"step": 3, "action": "Contrôler la configuration sudoers.", "example": "sudo visudo -c; sudo cat /etc/sudoers.d/*", "approval_required": False},
            {"step": 4, "action": "Révoquer les droits excessifs après validation humaine.", "example": "", "approval_required": True},
        ],
    },
    "malware": {
        "title": "Échantillon suspect détecté (YARA)",
        "trigger": "Analyse YARA avec règle déclenchée",
        "severity_hint": "critical",
        "steps": [
            {"step": 1, "action": "Isoler la machine concernée (approbation requise avant toute action réseau).", "example": "", "approval_required": True},
            {"step": 2, "action": "Conserver l'échantillon et son SHA-256 comme preuve.", "example": "sha256sum <fichier>", "approval_required": False},
            {"step": 3, "action": "Analyser dans un environnement isolé uniquement.", "example": "", "approval_required": False},
            {"step": 4, "action": "Rechercher la persistance et les connexions sortantes.", "example": "ss -tupn; crontab -l", "approval_required": False},
            {"step": 5, "action": "Planifier la remédiation avec sauvegarde et retour arrière.", "example": "", "approval_required": True},
        ],
    },
    "config_drift": {
        "title": "Dérive de configuration détectée",
        "trigger": "Différentiel de configuration avec anomalies",
        "severity_hint": "high",
        "steps": [
            {"step": 1, "action": "Lire l'explication en français du différentiel (anomalies).", "example": "", "approval_required": False},
            {"step": 2, "action": "Identifier l'auteur et la fenêtre du changement via le journal d'audit.", "example": "", "approval_required": False},
            {"step": 3, "action": "Comparer avec la sauvegarde précédente et le rapport d'audit.", "example": "", "approval_required": False},
            {"step": 4, "action": "Si non justifié : préparer une restauration approuvée (hash vérifié).", "example": "", "approval_required": True},
        ],
    },
    "default": {
        "title": "Procédure générale de réponse",
        "trigger": "Tout incident",
        "severity_hint": "medium",
        "steps": [
            {"step": 1, "action": "Qualifier l'incident : source, gravité, preuves disponibles.", "example": "", "approval_required": False},
            {"step": 2, "action": "Assigner un analyste responsable.", "example": "", "approval_required": False},
            {"step": 3, "action": "Contenir si nécessaire (action sensible = approbation humaine).", "example": "", "approval_required": True},
            {"step": 4, "action": "Documenter la chronologie et les preuves dans l'incident.", "example": "", "approval_required": False},
            {"step": 5, "action": "Résoudre, vérifier puis clôturer.", "example": "", "approval_required": False},
        ],
    },
}


def playbook_key(incident: SecurityIncident) -> str:
    haystack = f"{incident.title} {incident.description} {incident.source}".lower()
    if "ssh" in haystack and ("brute" in haystack or "force" in haystack or "connexion" in haystack):
        return "ssh_bruteforce"
    if "sudo" in haystack:
        return "sudo_abuse"
    if "yara" in haystack or "malware" in haystack or "webshell" in haystack:
        return "malware"
    if "configuration" in haystack or "config" in haystack or "drift" in haystack or "dérive" in haystack:
        return "config_drift"
    return "default"


def playbook_for(incident: SecurityIncident) -> dict[str, Any]:
    key = playbook_key(incident)
    return {"key": key, "incident_id": incident.id, **PLAYBOOKS[key], "notice": "Procédure destinée à un humain : le système n'exécute jamais ces commandes."}


def catalog() -> list[dict[str, Any]]:
    return [{"key": key, **value} for key, value in PLAYBOOKS.items()]
