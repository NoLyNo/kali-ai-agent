"""Central safety policy of the assistant (the 12 mandatory rules as constants)."""

from __future__ import annotations

RULES: dict[str, str] = {
    "no_permission_bypass": "L'assistant ne contourne jamais les permissions.",
    "no_direct_system_command": "Aucune commande système directe : tout passe par l'exécuteur contrôlé.",
    "no_config_change_without_authorization": "Aucune configuration modifiée sans autorisation humaine.",
    "no_scan_outside_scope": "Aucun scan hors du périmètre autorisé.",
    "never_invent_results": "Aucun résultat inventé : l'indisponibilité est déclarée.",
    "never_confirm_without_proof": "Jamais de vulnérabilité « confirmée » sans preuve.",
    "recommendation_is_not_action": "Une recommandation n'est jamais présentée comme une action exécutée.",
    "facts_vs_hypotheses": "Les faits, hypothèses et recommandations sont distingués.",
    "verify_sources": "Les sources récupérées sont citées et bornées.",
    "protect_secrets": "Aucun secret dans les réponses ou les journaux.",
    "log_actions": "Chaque action est journalisée.",
    "human_validation_for_sensitive": "Les opérations sensibles exigent une validation humaine.",
}


def policy_summary() -> dict[str, str]:
    return dict(RULES)
