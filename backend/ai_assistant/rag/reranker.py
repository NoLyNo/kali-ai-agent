"""Deterministic reranking of retrieved chunks (no model, no network).

The reranker never replaces the base retrieval score: it combines it with
explainable signals (verbatim phrase, longest consecutive term run, term overlap
with the chunk and its title, length penalty) and keeps the original score visible.
"""

from __future__ import annotations

from typing import Any

from backend.knowledge.rag import tokenize

DEFAULT_TOP_N = 20


def longest_common_run(query_tokens: list[str], text_tokens: list[str]) -> int:
    """Length of the longest consecutive sequence of query tokens found in the text."""
    best = 0
    for i in range(len(query_tokens)):
        for j in range(len(text_tokens)):
            run = 0
            while i + run < len(query_tokens) and j + run < len(text_tokens) and query_tokens[i + run] == text_tokens[j + run]:
                run += 1
            best = max(best, run)
    return best


def rerank(results: list[dict[str, Any]], query: str, top_n: int = DEFAULT_TOP_N) -> list[dict[str, Any]]:
    query_tokens = tokenize(query)
    query_set = set(query_tokens)
    phrase = (query or "").strip().lower()
    reranked: list[dict[str, Any]] = []
    for item in results[:top_n]:
        text = (item.get("text") or "").lower()
        title = (item.get("title") or "").lower()
        text_tokens = tokenize(text)
        exact = bool(phrase) and phrase in text
        run = longest_common_run(query_tokens, text_tokens)
        proximity = min(run / max(1, len(query_tokens)), 1.0)
        text_overlap = len(query_set & set(text_tokens)) / (len(query_set) or 1)
        title_overlap = len(query_set & set(tokenize(title))) / (len(query_set) or 1)
        length_penalty = min(len(text) / 4000.0, 1.0) * 0.1
        base = float(item.get("score") or 0.0)
        rerank_score = round(
            0.45 * base + 0.15 * (1.0 if exact else 0.0) + 0.20 * proximity + 0.15 * text_overlap + 0.05 * title_overlap - length_penalty,
            4,
        )
        reranked.append(
            {
                **item,
                "rerank_score": rerank_score,
                "rerank_basis": {
                    "base_score": base,
                    "exact_phrase": exact,
                    "longest_run": run,
                    "proximity": round(proximity, 2),
                    "text_overlap": round(text_overlap, 2),
                    "title_overlap": round(title_overlap, 2),
                    "length_penalty": round(length_penalty, 3),
                },
            }
        )
    reranked.sort(key=lambda row: -row["rerank_score"])
    return reranked
