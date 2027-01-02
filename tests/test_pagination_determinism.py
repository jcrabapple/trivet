"""Offline regression tests for fixed-depth pagination, deep-tier fallback, and deterministic ordering."""
from __future__ import annotations

import asyncio
import importlib
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIVET_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("TRIVET_SECRET_KEY", "test-secret-key-not-real")
    monkeypatch.setenv("TRIVET_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("TRIVET_USER", "")
    monkeypatch.setenv("TRIVET_PASS", "")
    monkeypatch.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    for name in (
        "KEENABLE_API_KEY", "EXA_API_KEY", "BRAVE_API_KEY", "TAVILY_API_KEY",
        "SERPER_API_KEY", "LINKUP_API_KEY", "FIRECRAWL_API_KEY", "VALYU_API_KEY",
        "PARALLEL_API_KEY", "PERPLEXITY_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _fresh(module: str):
    if module in sys.modules:
        del sys.modules[module]
    return importlib.import_module(module)


def _fresh_app():
    for mod in (
        "secrets_store", "db", "cache", "domains", "stats",
        "providers", "merge", "ranking", "thumb_proxy", "render", "app",
    ):
        _fresh(mod)
    return sys.modules["app"]


def _make_hits(engine: str, count: int, prefix: str = "item", *, image: bool = False):
    import providers

    hits = []
    for i in range(1, count + 1):
        url = f"https://{prefix}-{i:02d}.example.org/docs/guide-{i:02d}"
        kwargs = {}
        if image:
            kwargs = {
                "image_url": f"https://cdn.{prefix}-{i:02d}.example.org/img/{i:02d}.jpg",
                "thumb_url": f"https://thumb.{prefix}-{i:02d}.example.org/img/{i:02d}.jpg",
                "width": 800,
                "height": 600,
            }
        hits.append(
            providers.Hit(
                title=f"Comprehensive guide for {prefix} {i:02d}",
                url=url,
                snippet=(
                    f"Detailed technical documentation covering {prefix} topic {i:02d} "
                    f"with practical examples and references."
                ),
                engine=engine,
                rank=i,
                published="2026-06-01T00:00:00Z",
                **kwargs,
            )
        )
    return hits


def test_fixed_depth_pool_reuses_cache_and_has_zero_cross_page_overlap(env, monkeypatch):
    app_mod = _fresh_app()
    providers = sys.modules["providers"]
    merge_mod = sys.modules["merge"]

    calls: list[tuple[str, int, str]] = []

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", **kwargs):
        calls.append((spec.name, limit, mode))
        if mode == "images":
            return providers.EngineResult(
                name=spec.name,
                ok=True,
                hits=_make_hits(spec.name, min(limit, 35), prefix=f"img-{spec.name}", image=True),
                ms=12,
            )
        return providers.EngineResult(
            name=spec.name,
            ok=True,
            hits=_make_hits(spec.name, min(limit, 30), prefix=f"web-{spec.name}"),
            ms=12,
        )

    async def fake_reps(urls):
        return {}

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    monkeypatch.setattr(app_mod.reputation, "check_domains", fake_reps)

    async def run():
        # Web mode: fixed depth 50 across pages, page 2 & 3 hit cache with zero overlap.
        p1 = await app_mod.search("python asyncio", ["brave", "serper"], page=1, per=10,
                                  ss="moderate", time_range="any", use_cache=True, mode="web")
        p2 = await app_mod.search("python asyncio", ["brave", "serper"], page=2, per=10,
                                  ss="moderate", time_range="any", use_cache=True, mode="web")
        p3 = await app_mod.search("python asyncio", ["brave", "serper"], page=3, per=10,
                                  ss="moderate", time_range="any", use_cache=True, mode="web")
        return p1, p2, p3

    p1, p2, p3 = asyncio.run(run())

    assert p1["fetch"] == 50
    assert p2["fetch"] == 50
    assert p3["fetch"] == 50
    # Only page 1 hit upstream engines; pages 2 and 3 served directly from cache.
    assert len(calls) == 2
    assert all(limit == 50 for _, limit, _ in calls)
    assert p1["cached_age"] is None
    assert p2["cached_age"] is not None and p2["elapsed"] == 0.0
    assert p3["cached_age"] is not None and p3["elapsed"] == 0.0

    urls1 = [merge_mod.canonical_url(h.url) for h in p1["window"]]
    urls2 = [merge_mod.canonical_url(h.url) for h in p2["window"]]
    urls3 = [merge_mod.canonical_url(h.url) for h in p3["window"]]
    assert len(urls1) == 10 and len(urls2) == 10 and len(urls3) == 10
    assert set(urls1).isdisjoint(urls2)
    assert set(urls1).isdisjoint(urls3)
    assert set(urls2).isdisjoint(urls3)

    # Uncached pagination also uses fixed depth 50 and produces zero cross-page overlap.
    calls.clear()

    async def run_uncached():
        u1 = await app_mod.search("python asyncio", ["brave", "serper"], page=1, per=10,
                                  ss="moderate", time_range="any", use_cache=False, mode="web")
        u2 = await app_mod.search("python asyncio", ["brave", "serper"], page=2, per=10,
                                  ss="moderate", time_range="any", use_cache=False, mode="web")
        return u1, u2

    u1, u2 = asyncio.run(run_uncached())
    assert [limit for _, limit, _ in calls] == [50, 50, 50, 50]
    u_urls1 = [merge_mod.canonical_url(h.url) for h in u1["window"]]
    u_urls2 = [merge_mod.canonical_url(h.url) for h in u2["window"]]
    assert u_urls1 == urls1
    assert u_urls2 == urls2
    assert set(u_urls1).isdisjoint(u_urls2)

    # Image mode: fixed depth capped at 60 and page 2 hits cache with zero overlap.
    calls.clear()

    async def run_images():
        i1 = await app_mod.search("red panda", ["brave"], page=1, per=10,
                                  ss="moderate", time_range="any", use_cache=True, mode="images")
        i2 = await app_mod.search("red panda", ["brave"], page=2, per=10,
                                  ss="moderate", time_range="any", use_cache=True, mode="images")
        return i1, i2

    i1, i2 = asyncio.run(run_images())
    assert i1["fetch"] == 60
    assert i2["fetch"] == 60
    assert len(calls) == 1 and calls[0] == ("brave", 60, "images")
    assert i2["cached_age"] is not None
    img1 = [merge_mod.canonical_url(h.image_url or h.url) for h in i1["window"]]
    img2 = [merge_mod.canonical_url(h.image_url or h.url) for h in i2["window"]]
    assert len(img1) == 10 and len(img2) == 10
    assert set(img1).isdisjoint(img2)


def test_deep_tier_fallback_runs_on_page_two_when_fast_hits_only_cover_page_one(env, monkeypatch):
    app_mod = _fresh_app()
    providers = sys.modules["providers"]

    called_engines: list[str] = []

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", **kwargs):
        called_engines.append(spec.name)
        if spec.name == "brave":
            # 12 surviving hits: enough for page 1 (per=10), not enough for page 2 (needed=20).
            return providers.EngineResult(
                name="brave", ok=True, hits=_make_hits("brave", 12, prefix="fast"), ms=15,
            )
        if spec.name == "valyu":
            return providers.EngineResult(
                name="valyu", ok=True, hits=_make_hits("valyu", 15, prefix="deep"), ms=80,
            )
        return providers.EngineResult(name=spec.name, ok=True, hits=[], ms=5)

    async def fake_reps(urls):
        return {}

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    monkeypatch.setattr(app_mod.reputation, "check_domains", fake_reps)

    async def run():
        # Page 1: 12 surviving fast hits >= 10 -> deep engine skipped, cached.
        p1 = await app_mod.search("rust traits", ["brave", "valyu"], page=1, per=10,
                                  ss="moderate", time_range="any", use_cache=True,
                                  deep_policy="auto", mode="web")
        # Page 2 (with cache enabled): needed=20 > 12 and deep was skipped -> deep engine runs!
        p2 = await app_mod.search("rust traits", ["brave", "valyu"], page=2, per=10,
                                  ss="moderate", time_range="any", use_cache=True,
                                  deep_policy="auto", mode="web")
        # Page 3: deep engine already ran in the updated cache -> serves from cache.
        p3 = await app_mod.search("rust traits", ["brave", "valyu"], page=3, per=10,
                                  ss="moderate", time_range="any", use_cache=True,
                                  deep_policy="auto", mode="web")
        return p1, p2, p3

    p1, p2, p3 = asyncio.run(run())

    valyu_p1 = next(r for r in p1["results"] if r.name == "valyu")
    assert valyu_p1.skipped is True
    assert len(p1["window"]) == 10

    valyu_p2 = next(r for r in p2["results"] if r.name == "valyu")
    assert valyu_p2.skipped is False
    assert "valyu" in called_engines
    assert len(p2["window"]) == 10  # filled by deep engine instead of only 2 fast leftovers

    # Page 3 reuses the enriched cache without re-invoking engines.
    assert p3["cached_age"] is not None
    assert called_engines.count("valyu") == 1


def test_deep_tier_remains_skipped_on_page_two_when_fast_hits_cover_page_two(env, monkeypatch):
    app_mod = _fresh_app()
    providers = sys.modules["providers"]

    called_engines: list[str] = []

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", **kwargs):
        called_engines.append(spec.name)
        return providers.EngineResult(
            name=spec.name, ok=True, hits=_make_hits(spec.name, 25, prefix="fast"), ms=15,
        )

    async def fake_reps(urls):
        return {}

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    monkeypatch.setattr(app_mod.reputation, "check_domains", fake_reps)

    async def run():
        p1 = await app_mod.search("sqlite wal", ["brave", "valyu"], page=1, per=10,
                                  ss="moderate", time_range="any", use_cache=True,
                                  deep_policy="auto", mode="web")
        p2 = await app_mod.search("sqlite wal", ["brave", "valyu"], page=2, per=10,
                                  ss="moderate", time_range="any", use_cache=True,
                                  deep_policy="auto", mode="web")
        return p1, p2

    p1, p2 = asyncio.run(run())
    assert len(p1["window"]) == 10
    assert called_engines == ["brave"]
    assert p2["cached_age"] is not None
    assert len(p2["window"]) == 10


def test_merge_is_deterministic_under_reversed_engine_order(env):
    providers = _fresh("providers")
    merge_mod = _fresh("merge")

    r_brave = providers.EngineResult(
        name="brave",
        ok=True,
        hits=[
            # Shared URL with tracking param, stub title, thin snippet, relative date, origin thumb, lower res
            providers.Hit(
                title="Short",
                url="http://www.shared.example/article?utm_source=brave",
                snippet="Brief stub",
                engine="brave",
                rank=1,
                published="2 days ago",
                image_url="https://cdn.shared.example/photo.jpg?utm_medium=brave",
                thumb_url="https://cdn.shared.example/photo.jpg",
                width=640,
                height=480,
                source_name="News",
                duration="5:10",
                channel="Tech",
                views=500,
            ),
            # Equal-score single-engine tie candidate (beta)
            providers.Hit(
                title="Beta Documentation Guide",
                url="https://beta.example/docs",
                snippet="Detailed guide for beta systems and architecture patterns.",
                engine="brave",
                rank=2,
            ),
        ],
    )
    r_serper = providers.EngineResult(
        name="serper",
        ok=True,
        hits=[
            # Same shared URL with cleaner HTTPS URL, fuller title/snippet, absolute date, CDN thumb, higher res
            providers.Hit(
                title="Complete Engineering Guide to Shared Systems",
                url="https://shared.example/article",
                snippet=(
                    "A comprehensive technical reference covering distributed consensus, "
                    "deterministic ranking, and reproducible search pagination."
                ),
                engine="serper",
                rank=1,
                published="2026-09-15T14:30:00Z",
                image_url="https://cdn.shared.example/photo.jpg",
                thumb_url="https://encrypted-tbn0.gstatic.com/images?q=tbn:shared",
                width=1920,
                height=1080,
                source_name="Engineering Daily",
                duration="05:10",
                channel="Tech Channel Official",
                views=14200,
            ),
            # Equal-score single-engine tie candidate (alpha) — should sort before beta
            providers.Hit(
                title="Alpha Documentation Guide",
                url="https://alpha.example/docs",
                snippet="Detailed guide for alpha systems and architecture patterns.",
                engine="serper",
                rank=2,
            ),
        ],
    )

    fwd = merge_mod.merge([r_brave, r_serper])
    rev = merge_mod.merge([r_serper, r_brave])

    assert [asdict(h) for h in fwd] == [asdict(h) for h in rev]

    # Verify deterministic metadata winners on the fused hit.
    top = fwd[0]
    assert top.url == "https://shared.example/article"
    assert top.title == "Complete Engineering Guide to Shared Systems"
    assert "comprehensive technical reference" in top.snippet
    assert top.published == "2026-09-15T14:30:00Z"
    assert top.image_url == "https://cdn.shared.example/photo.jpg"
    assert top.thumb_url == "https://encrypted-tbn0.gstatic.com/images?q=tbn:shared"
    assert (top.width, top.height) == (1920, 1080)
    assert top.source_name == "Engineering Daily"
    assert top.duration == "05:10"
    assert top.channel == "Tech Channel Official"
    assert top.views == 14200
    assert top.engines == ["brave", "serper"]

    # Verify canonical URL ascending tie-break on equal-score/equal-rank hits.
    assert [merge_mod.canonical_url(h.url) for h in fwd[1:]] == [
        "https://alpha.example/docs",
        "https://beta.example/docs",
    ]


def test_rank_rrf_and_media_tie_breaking_is_order_independent(env):
    app_mod = _fresh_app()
    merge_mod = sys.modules["merge"]
    ranking_mod = sys.modules["ranking"]

    # Three hits with identical features/scores/ranks so only canonical URL distinguishes them.
    hits = [
        merge_mod.MergedHit(
            title="Widget reference manual",
            url=f"https://{host}/manual",
            snippet="Concise widget reference manual for developers and operators.",
            engines=["serper"],
            score=1.0 / 61.0,
            best_rank=1,
            published="2026-08-01T00:00:00Z",
            sources=[{"e": "serper", "r": 1, "s": None}],
            width=800,
            height=600,
        )
        for host in ("zeta.example", "alpha.example", "middle.example")
    ]
    expected = [
        "https://alpha.example/manual",
        "https://middle.example/manual",
        "https://zeta.example/manual",
    ]

    # 1. Web ranking (ranking.rank)
    w_fwd = ranking_mod.rank(hits, "widget reference")
    w_rev = ranking_mod.rank(list(reversed(hits)), "widget reference")
    assert [r.hit.url for r in w_fwd] == expected
    assert [r.hit.url for r in w_rev] == expected

    # 2. Raw RRF mode (app._order with ranker="rrf")
    r_fwd = app_mod._order(hits, "widget reference", ranker="rrf")
    r_rev = app_mod._order(list(reversed(hits)), "widget reference", ranker="rrf")
    assert [r.hit.url for r in r_fwd] == expected
    assert [r.hit.url for r in r_rev] == expected

    # 3. Media ranking (app._order_media)
    m_fwd = app_mod._order_media(hits)
    m_rev = app_mod._order_media(list(reversed(hits)))
    assert [r.hit.url for r in m_fwd] == expected
    assert [r.hit.url for r in m_rev] == expected
