"""Shared offline ranking evaluation metrics (URL relevance, nDCG@k, MRR@k).

Kept dependency-free (stdlib only) so offline evaluation scripts such as
eval/combo_bench.py can share identical scoring without importing app.py.
"""
from __future__ import annotations

import math

K = 10


def is_relevant(url: str, expect: list[str]) -> int:
    """Return 1 if any expected URL substring matches case-insensitively, else 0."""
    low = url.lower()
    return 1 if any(pat.lower() in low for pat in expect) else 0


def gains_for(urls: list[str], expect: list[str], k: int = K) -> list[int]:
    """Compute binary relevance gains for the top-k URLs."""
    return [is_relevant(url, expect) for url in urls[:max(k, 0)]]


def ndcg(gains: list[int], k: int = K) -> float:
    """Compute nDCG@k over relevance gains, returning 0.0 when no gain is positive."""
    top = gains[:max(k, 0)]
    dcg = sum(g / math.log2(i + 2) for i, g in enumerate(top))
    ideal = sorted(top, reverse=True)
    idcg = sum(g / math.log2(i + 2) for i, g in enumerate(ideal))
    return dcg / idcg if idcg else 0.0


def mrr(gains: list[int], k: int = K) -> float:
    """Compute MRR@k over relevance gains, returning 0.0 when no gain is positive."""
    for i, g in enumerate(gains[:max(k, 0)], start=1):
        if g:
            return 1.0 / i
    return 0.0
