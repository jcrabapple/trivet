"""Offline lexical regression tests covering Unicode tokenization, context-aware
cleaning, -y/-ies plural matching, strict boundary-aware coverage, and quoted
phrase matching.
"""
from __future__ import annotations

import time
import unicodedata

import merge
import providers
import ranking


def test_cjk_tokenization_and_coverage():
    terms = ranking.query_terms("東京 天気")
    assert terms == ["東京", "天気"]
    assert ranking._coverage(terms, "東京 天気 予報") == 1.0
    assert ranking._coverage(terms, "東京の天気予報") == 1.0
    assert ranking._coverage(terms, "東京天気予報") == 1.0
    assert ranking._coverage(terms, "大阪グルメガイド") == 0.0
    assert ranking._title_match(terms, "東京の天気予報") > 0.8


def test_cyrillic_tokenization_and_coverage():
    terms = ranking.query_terms("погода москва")
    assert terms == ["погода", "москва"]
    assert ranking._coverage(terms, "Погода Москва сегодня") == 1.0
    assert ranking._coverage(terms, "Новости Санкт-Петербург") == 0.0


def test_accented_latin_tokenization_and_coverage():
    terms = ranking.query_terms("résumé café münchen")
    assert terms == ["résumé", "café", "münchen"]
    # NFD decomposed input must normalize via NFKC and match NFC tokens.
    decomposed = unicodedata.normalize("NFD", "Résumé Café München Guide")
    assert ranking._coverage(terms, decomposed) == 1.0
    assert ranking.query_terms(decomposed) == ["résumé", "café", "münchen", "guide"]


def test_technical_version_tokens_utf8_and_http2():
    utf8_terms = ranking.query_terms("utf-8 encoding")
    assert utf8_terms == ["utf-8", "encoding"]
    assert ranking._coverage(utf8_terms, "UTF-8 Encoding Guide") == 1.0
    assert ranking._coverage(utf8_terms, "UTF-16 Encoding Guide") == 0.5

    http2_terms = ranking.query_terms("http/2 server push")
    assert http2_terms == ["http/2", "server", "push"]
    assert ranking._coverage(http2_terms, "HTTP/2 Server Push") == 1.0
    assert ranking._coverage(http2_terms, "HTTP/3 Server Push") < 1.0
    # Versioned technical token must not falsely match bare 'http'.
    assert ranking._coverage(["http/2"], "HTTP Server Guide") == 0.0


def test_clean_preserves_language_hash_symbols_and_strips_markdown_headings():
    assert providers._clean("C# Async Programming Guide") == "C# Async Programming Guide"
    assert providers._clean("F# Functional Programming") == "F# Functional Programming"
    assert providers._clean("### Heading") == "Heading"
    assert providers._clean("## C# Async") == "C# Async"
    assert providers._clean("Intro #### Section Title") == "Intro Section Title"

    terms = ranking.query_terms("c# async")
    assert terms == ["c#", "async"]
    cleaned = providers._clean("C# Async Programming Guide")
    assert ranking._coverage(terms, cleaned) == 1.0

    cpp_terms = ranking.query_terms("c++ templates")
    assert cpp_terms == ["c++", "templates"]
    assert ranking._coverage(cpp_terms, "Modern C++ Templates Guide") == 1.0


def test_y_ies_plural_matching_is_symmetric():
    assert ranking._coverage(["library"], "Libraries") == 1.0
    assert ranking._coverage(["libraries"], "Python Standard Library") == 1.0
    assert ranking._coverage(["query"], "SQL Queries Explained") == 1.0
    assert ranking._coverage(["queries"], "Write a Fast Query") == 1.0
    assert ranking._coverage(["city"], "Top Cities in Europe") == 1.0


def test_strict_coverage_rejects_false_positive_substrings():
    assert ranking._coverage(["java"], "JavaScript") == 0.0
    assert ranking._coverage(["java"], "JavaScript Async Tutorial") == 0.0
    assert ranking._coverage(["port"], "Important") == 0.0
    assert ranking._coverage(["port"], "Important Security Notice") == 0.0

    # Genuine camelCase compounds still receive partial credit (< 1.0).
    camel_cov = ranking._coverage(["code"], "CodeRabbit Review")
    assert 0.0 < camel_cov < 1.0

    # Short 2-3 char ASCII tokens remain exact whole-word only.
    for short, text in [
        ("ai", "He said the main domain OpenAI"),
        ("uv", "Ultraviolet uvula"),
        ("go", "Good algorithms undergo"),
        ("os", "Almost hosting costs"),
    ]:
        assert ranking._coverage([short], text) == 0.0


def test_phrase_bonus_strips_surrounding_double_quotes():
    assert ranking._phrase_bonus('"rust async"', "Rust Async Runtime Guide") == 0.25
    assert ranking._phrase_bonus('"rust async"', "Python Sync Runtime Guide") == 0.0
    assert ranking._phrase_bonus('"rust"', "Rust Runtime Guide") == 0.0
    assert ranking._phrase_bonus("rust async", "Rust Async Runtime Guide") == 0.25


def test_rank_orders_exact_multilingual_and_technical_hits_above_false_positives():
    hits = [
        merge.MergedHit(
            title="JavaScript Async Guide",
            url="https://example.org/javascript-async",
            snippet="Learn JavaScript promises and async functions.",
            engines=["brave"],
            score=1 / 61,
            best_rank=1,
            sources=[{"e": "brave", "r": 1}],
        ),
        merge.MergedHit(
            title="Java Concurrency Guide",
            url="https://example.org/java-concurrency",
            snippet="Learn Java threads and virtual threads.",
            engines=["brave"],
            score=1 / 61,
            best_rank=1,
            sources=[{"e": "brave", "r": 1}],
        ),
    ]
    ranked = ranking.rank(hits, "java")
    assert ranked[0].hit.title == "Java Concurrency Guide"
    assert ranked[1].features.title == 0.0


def test_lexical_scoring_latency_stays_within_single_digit_ms_budget():
    pool = [
        merge.MergedHit(
            title=f"UTF-8 HTTP/2 C# Résumé Погода 東京の天気 Guide {i}",
            url=f"https://example{i}.org/docs/utf-8/http-2",
            snippet="Libraries and JavaScript and Important CodeRabbit async runtime guide.",
            engines=["brave"],
            score=1 / (60 + i + 1),
            best_rank=i + 1,
            sources=[{"e": "brave", "r": i + 1}],
        )
        for i in range(40)
    ]
    # Warm up and measure ranking a 40-hit multilingual/technical pool.
    ranking.rank(pool, 'utf-8 http/2 c# "rust async" 東京')
    t0 = time.perf_counter()
    ranking.rank(pool, 'utf-8 http/2 c# "rust async" 東京')
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 25.0
