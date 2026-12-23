"""Response synthesis: professional formats with explicit statement natures.

Never invents content: it reorganizes what the reasoning trace actually
produced (facts, hypotheses, recommendations) and keeps sources/uncertainties
visible. Recommendations are always distinct from executed operations.
"""

from __future__ import annotations

from typing import Any

FORMATS = ("conversational", "analysis", "report", "action_plan", "recommendation", "diagnostic", "executive")

# Which sections a format displays (content still comes from the real trace).
FORMAT_SECTIONS: dict[str, tuple[str, ...]] = {
    "conversational": (),
    "analysis": ("hypotheses", "recommendations"),
    "report": ("facts", "hypotheses", "recommendations"),
    "action_plan": ("recommendations",),
    "recommendation": ("recommendations",),
    "diagnostic": ("hypotheses", "recommendations"),
    "executive": ("facts", "recommendations"),
}

SECTION_TITLES = {
    "facts": "Faits observés",
    "hypotheses": "Hypothèses à vérifier",
    "recommendations": "Recommandations (aucune action exécutée)",
}


def _trace_lists(trace: dict[str, Any] | None) -> dict[str, list[str]]:
    trace = trace or {}
    return {
        "facts": [str(item.get("statement", "")) for item in trace.get("observed_facts") or [] if item.get("statement")],
        "hypotheses": [str(item.get("statement", "")) for item in trace.get("hypotheses") or [] if item.get("statement")],
        "recommendations": [str(item.get("action", "")) for item in trace.get("recommendations") or [] if item.get("action")],
    }


def synthesize(
    answer: str,
    *,
    format: str,
    reasoning_trace: dict[str, Any] | None = None,
    sources: list[str] | None = None,
    uncertainty: list[str] | None = None,
) -> dict[str, Any]:
    fmt = format if format in FORMATS else "conversational"
    lists = _trace_lists(reasoning_trace)
    structured = {
        "facts": lists["facts"][:8],
        "hypotheses": lists["hypotheses"][:5],
        "recommendations": lists["recommendations"][:5],
        "uncertainties": (uncertainty or [])[:5],
        "sources": (sources or [])[:8],
        "format": fmt,
        "note": "Faits, hypothèses et recommandations sont distingués ; aucune opération n'est exécutée par la synthèse.",
    }

    parts = [answer.rstrip()]
    for section in FORMAT_SECTIONS[fmt]:
        items = structured.get(section) or []
        if not items:
            continue
        parts.append(f"\n\n{SECTION_TITLES[section]} :\n" + "\n".join(f"- {item}" for item in items))
    if structured["uncertainties"]:
        parts.append("\n\nIncertitudes :\n" + "\n".join(f"- {item}" for item in structured["uncertainties"]))
    if structured["sources"] and "Sources" not in answer:
        parts.append("\n\nSources : " + " · ".join(structured["sources"]))
    return {"answer": "\n".join(parts), "format": fmt, "structured": structured}
