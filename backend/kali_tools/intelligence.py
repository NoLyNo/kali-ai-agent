"""Tool intelligence: compare, select, estimate and detect conflicts.

Selection is deterministic and always explained; the AI may recommend a
strategy but authorization decisions stay rule-based.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.kali_tools.compatibility import check_compatibility
from backend.tools.manager import DEFAULT_METADATA, TOOL_METADATA
from backend.tools.registry import tool_registry

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
HEAVY_CAPABILITIES = {"packet_capture", "vulnerability_scan", "web_scan", "network_scan"}


def _meta(tool_id: str) -> dict[str, Any]:
    return {**DEFAULT_METADATA, **TOOL_METADATA.get(tool_id, {})}


def _capability_tools(capability: str) -> list[str]:
    return [t["name"] for t in tool_registry.status() if capability in _meta(t["name"])["capabilities"]]


def compare_tools(db: Session, capability: str) -> dict[str, Any]:
    entries = []
    for tool_id in _capability_tools(capability):
        detected = next(t for t in tool_registry.status() if t["name"] == tool_id)
        compatibility = check_compatibility(db, tool_id)
        meta = _meta(tool_id)
        entries.append(
            {
                "tool_id": tool_id,
                "available": detected["available"],
                "compatibility": compatibility["status"],
                "risk": meta["risk"],
                "requires_root": detected["requires_root"],
                "output_format": meta["output"],
                "team": meta["team"],
            }
        )
    entries.sort(key=lambda e: (not e["available"], RISK_ORDER.get(e["risk"], 9), e["requires_root"], e["tool_id"]))
    return {
        "capability": capability,
        "tools": entries,
        "explanation": (
            f"{len(entries)} outil(s) fournissent la capacité '{capability}' ; triés par disponibilité, risque croissant puis absence de privilège."
            if entries
            else f"Aucun outil en liste blanche ne fournit la capacité '{capability}'."
        ),
        "deterministic": True,
    }


def select_tool(db: Session, capability: str) -> dict[str, Any]:
    comparison = compare_tools(db, capability)
    best = next((tool for tool in comparison["tools"] if tool["available"]), None)
    if best is None:
        return {
            "capability": capability,
            "selected": None,
            "alternatives": comparison["tools"],
            "explanation": f"Aucun outil disponible pour la capacité '{capability}' sur cet hôte : les outils indisponibles sont listés avec leur raison dans /tools/catalog.",
            "deterministic": True,
        }
    return {
        "capability": capability,
        "selected": best,
        "alternatives": [t for t in comparison["tools"] if t["tool_id"] != best["tool_id"]],
        "explanation": (
            f"'{best['tool_id']}' sélectionné : disponible, statut de compatibilité {best['compatibility']}, "
            f"risque {best['risk']}" + (", privilèges root requis" if best["requires_root"] else ", sans privilège root") + "."
        ),
        "deterministic": True,
    }


def estimate_resources(tool_id: str, target_count: int = 1) -> dict[str, Any]:
    spec = tool_registry.get(tool_id)
    settings = get_settings()
    target_count = max(1, min(target_count, 256))
    per_target_seconds = min(settings.tool_timeout_seconds, 5)
    return {
        "tool_id": tool_id,
        "tool_category": spec.category,
        "target_count": target_count,
        "estimated_duration_seconds": min(settings.tool_timeout_seconds, per_target_seconds * target_count),
        "estimated_ram_mb": settings.tool_memory_mb,
        "concurrency_limit": settings.max_concurrent_tools,
        "assumptions": [
            f"durée ≈ min(timeout global {settings.tool_timeout_seconds}s, {per_target_seconds}s × {target_count} cibles)",
            f"RAM plafonnée par l'exécuteur : {settings.tool_memory_mb} Mo",
            f"profil de ressources : {settings.resource_profile}",
        ],
        "note": "Estimation heuristique documentée, pas une mesure réelle.",
    }


def detect_conflicts(tool_ids: list[str]) -> dict[str, Any]:
    if not tool_ids:
        from backend.core.errors import ValidationError

        raise ValidationError("tool_ids is required", {"example": ["tshark", "tcpdump"]})
    resolved = [tool_registry.get(tool_id) for tool_id in tool_ids[:8]]
    conflicts = []
    for i, first in enumerate(resolved):
        for second in resolved[i + 1 :]:
            if first.binary == second.binary and first.builtin is None and second.builtin is None:
                conflicts.append({"tools": [first.name, second.name], "type": "same_binary", "explanation": f"Les deux utilisent {first.binary} : exécution simultanée non fiable."})
            if first.requires_root and second.requires_root:
                conflicts.append({"tools": [first.name, second.name], "type": "privileged_concurrency", "explanation": "Deux opérations privilégiées simultanées : une seule à la fois."})
            caps_first, caps_second = set(_meta(first.name)["capabilities"]), set(_meta(second.name)["capabilities"])
            heavy = (caps_first & caps_second) & HEAVY_CAPABILITIES
            if heavy:
                conflicts.append({"tools": [first.name, second.name], "type": "heavy_capability_overlap", "explanation": f"Capacités lourdes communes : {sorted(heavy)} - séquentiel recommandé sur 8 Go."})
    return {
        "tools": [t.name for t in resolved],
        "conflicts": conflicts,
        "safe_to_run_together": not conflicts,
        "note": "Détection déterministe fondée sur les fiches d'outils réelles.",
    }
