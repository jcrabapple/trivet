"""Unit tests for shared ranking evaluation metrics in eval_metrics.py and callers."""
from __future__ import annotations

import ast
import importlib.util
import json
import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import eval_metrics


def test_eval_metrics_module_has_zero_local_imports():
    tree = ast.parse((ROOT / "eval_metrics.py").read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert set(imported) == {"__future__", "math"}


def test_is_relevant_case_insensitive_against_eval_queries_mixed_case_patterns():
    queries = json.loads((ROOT / "eval/queries.json").read_text(encoding="utf-8"))
    mixed_case_patterns = [
        pat
        for spec in queries
        for pat in spec["expect"]
        if pat != pat.lower()
    ]
    assert len(mixed_case_patterns) == 9

    for spec in queries:
        for pat in spec["expect"]:
            if pat != pat.lower():
                lower_url = f"https://{pat.lower()}/extra"
                upper_url = f"https://{pat.upper()}/extra"
                assert eval_metrics.is_relevant(lower_url, spec["expect"]) == 1
                assert eval_metrics.is_relevant(upper_url, spec["expect"]) == 1

    assert eval_metrics.is_relevant("https://example.com/unrelated", mixed_case_patterns) == 0
    assert eval_metrics.is_relevant("https://example.com/anything", []) == 0
    assert eval_metrics.is_relevant("", ["example.com"]) == 0


def test_empty_and_all_zero_gains_return_zero():
    assert eval_metrics.gains_for([], ["example.com"]) == []
    assert eval_metrics.gains_for(["https://other.test/"], ["example.com"]) == [0]
    assert eval_metrics.ndcg([]) == 0.0
    assert eval_metrics.ndcg([0, 0, 0]) == 0.0
    assert eval_metrics.mrr([]) == 0.0
    assert eval_metrics.mrr([0, 0, 0]) == 0.0
    assert eval_metrics.gains_for(["https://example.com/"], ["example.com"], k=0) == []
    assert eval_metrics.ndcg([1, 1], k=0) == 0.0
    assert eval_metrics.mrr([1, 1], k=0) == 0.0


def test_ndcg_and_mrr_values():
    assert eval_metrics.ndcg([1, 0, 0]) == pytest.approx(1.0)
    assert eval_metrics.mrr([1, 0, 0]) == pytest.approx(1.0)

    # Single hit at rank 2: dcg = 1/log2(3), idcg = 1/log2(2) = 1.0
    assert eval_metrics.ndcg([0, 1, 0]) == pytest.approx(1.0 / math.log2(3))
    assert eval_metrics.mrr([0, 1, 0]) == pytest.approx(0.5)

    # Hits at rank 2 and rank 4
    expected_dcg = 1.0 / math.log2(3) + 1.0 / math.log2(5)
    expected_idcg = 1.0 / math.log2(2) + 1.0 / math.log2(3)
    assert eval_metrics.ndcg([0, 1, 0, 1]) == pytest.approx(expected_dcg / expected_idcg)
    assert eval_metrics.mrr([0, 1, 0, 1]) == pytest.approx(0.5)


def test_top_k_truncation_for_gains_ndcg_and_mrr():
    # Relevant URL beyond rank K must not inflate idcg or produce a non-zero score
    urls = [f"https://miss{i}.example/" for i in range(eval_metrics.K)] + [
        "https://reddit.com/r/sourdough/comments/123"
    ]
    gains = eval_metrics.gains_for(urls, ["reddit.com/r/Sourdough"])
    assert len(gains) == eval_metrics.K
    assert gains == [0] * eval_metrics.K
    assert eval_metrics.ndcg(gains) == 0.0
    assert eval_metrics.mrr(gains) == 0.0

    # Relevant URL at rank 1 and another beyond rank K: idcg only reflects top-K
    urls_with_first = ["https://reddit.com/r/sourdough/comments/1"] + [
        f"https://miss{i}.example/" for i in range(eval_metrics.K)
    ] + ["https://reddit.com/r/breadit/comments/2"]
    gains_first = eval_metrics.gains_for(
        urls_with_first, ["reddit.com/r/Sourdough", "reddit.com/r/Breadit"]
    )
    assert len(gains_first) == eval_metrics.K
    assert eval_metrics.ndcg(gains_first) == pytest.approx(1.0)

    # Direct top-k truncation on ndcg and mrr when gains list exceeds k
    assert eval_metrics.ndcg([1, 0, 0, 1], k=2) == pytest.approx(1.0)
    assert eval_metrics.ndcg([0, 0, 1], k=2) == 0.0
    assert eval_metrics.mrr([0, 0, 1], k=2) == 0.0
    assert eval_metrics.mrr([0, 0, 1], k=3) == pytest.approx(1.0 / 3)


def test_eval_scripts_use_shared_metrics_without_local_duplicates():
    spec = importlib.util.spec_from_file_location("combo_bench", ROOT / "eval/combo_bench.py")
    assert spec and spec.loader
    combo_bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(combo_bench)

    assert not hasattr(combo_bench, "_ndcg")
    assert not hasattr(combo_bench, "K")

    # End-to-end check: combo_bench.evaluate matches lowercase URL against mixed-case pattern
    rows = [
        {
            "q": "why does my sourdough starter smell like acetone",
            "expect": ["reddit.com/r/Sourdough", "reddit.com/r/Breadit"],
            "engines": {
                "brave": {
                    "ok": True,
                    "ms": 120,
                    "error": None,
                    "hits": [
                        {
                            "title": "Sourdough starter smells like acetone",
                            "url": "https://www.reddit.com/r/sourdough/comments/abc/acetone/",
                            "snippet": "Feed your sourdough starter more frequently.",
                            "rank": 1,
                        }
                    ],
                }
            },
        }
    ]
    res = combo_bench.evaluate(rows, ("brave",))
    assert res["ndcg"] == pytest.approx(1.0)

    # Check eval_rank.py and tune_rank.py removed their duplicated helpers and math imports
    for filename, forbidden_funcs in (
        ("eval_rank.py", {"is_relevant", "ndcg", "mrr"}),
        ("tune_rank.py", {"relevant", "scores_for"}),
    ):
        tree = ast.parse((ROOT / filename).read_text(encoding="utf-8"))
        defined = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        assert defined.isdisjoint(forbidden_funcs)
        imports = {
            alias.name
            for node in tree.body
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        assert "eval_metrics" in imports
        assert "math" not in imports
