"""Tests for the dedicated Videos search tab, providers, filtering, and proxied cards."""
from __future__ import annotations

import asyncio
import importlib
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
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
    for mod in ("secrets_store", "db", "cache", "domains", "stats",
                "providers", "merge", "thumb_proxy", "render", "app"):
        _fresh(mod)
    return sys.modules["app"]


class _SyncASGIClient:
    def __init__(self, asgi_app):
        self._app = asgi_app
        self.cookies = httpx.Cookies()

    def _request(self, method: str, url: str, **kwargs):
        kwargs.setdefault("follow_redirects", True)

        async def _send():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self._app),
                base_url="http://testserver",
            ) as client:
                client.cookies.update(self.cookies)
                resp = await client.request(method, url, **kwargs)
                self.cookies = client.cookies
                return resp

        return asyncio.run(_send())

    def get(self, url: str, **kwargs):
        return self._request("GET", url, **kwargs)


def test_brave_videos_adapter(env):
    providers = _fresh("providers")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["params"] = dict(request.url.params)
        return httpx.Response(200, json={
            "results": [
                {
                    "title": "Crust of Rust: async/await",
                    "url": "https://www.youtube.com/watch?v=abc123",
                    "description": "Deep dive into Rust futures.",
                    "age": "3 months ago",
                    "thumbnail": {"src": "https://imgs.search.brave.com/thumb1.jpg"},
                    "video": {
                        "duration": "14:28",
                        "views": 184200,
                        "creator": "Jon Gjengset",
                        "publisher": "YouTube",
                    },
                },
                {
                    "title": "ISO duration video",
                    "url": "https://vimeo.com/999",
                    "description": "Vimeo clip",
                    "page_age": "2026-10-01T00:00:00Z",
                    "thumbnail": {"original": "javascript:alert(1)"},
                    "video": {"duration": "PT1H02M05S", "views": "4,500", "author": "Vimeo Creator"},
                },
                {
                    "title": "Bad scheme",
                    "url": "javascript:alert(1)",
                    "video": {"duration": "01:00"},
                },
            ]
        })

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            opts = providers.QueryOpts(time_range="month", safesearch="strict")
            return await providers.brave_videos(client, "rust async", 18, "brave-key", opts)

    hits, cost = asyncio.run(_run())
    assert cost is None
    assert seen["method"] == "GET"
    assert seen["url"].startswith("https://api.search.brave.com/res/v1/videos/search")
    assert seen["headers"]["x-subscription-token"] == "brave-key"
    assert seen["params"]["freshness"] == "pm"
    assert seen["params"]["safesearch"] == "strict"

    assert len(hits) == 2
    assert hits[0].title == "Crust of Rust: async/await"
    assert hits[0].duration == "14:28"
    assert hits[0].channel == "Jon Gjengset"
    assert hits[0].views == 184200
    assert hits[0].source_name == "YouTube"
    assert hits[0].thumb_url == "https://imgs.search.brave.com/thumb1.jpg"
    assert hits[0].image_url == ""

    assert hits[1].duration == "1:02:05"
    assert hits[1].views == 4500
    assert hits[1].channel == "Vimeo Creator"
    assert hits[1].thumb_url == ""  # javascript: thumbnail stripped


def test_serper_videos_adapter(env):
    providers = _fresh("providers")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = request.read().decode("utf-8")
        return httpx.Response(200, json={
            "videos": [
                {
                    "title": "Async/Await in Rust",
                    "link": "https://www.youtube.com/watch?v=xyz789",
                    "snippet": "Complete beginner tutorial.",
                    "imageUrl": "https://i.ytimg.com/vi/xyz789/hqdefault.jpg",
                    "duration": "26:10",
                    "source": "YouTube",
                    "channel": "Let's Get Rusty",
                    "date": "5 months ago",
                }
            ]
        })

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            opts = providers.QueryOpts(time_range="week", safesearch="strict")
            return await providers.serper_videos(client, "rust async", 18, "serper-key", opts)

    hits, cost = asyncio.run(_run())
    assert cost is None
    assert seen["method"] == "POST"
    assert seen["url"] == "https://google.serper.dev/videos"
    assert seen["headers"]["x-api-key"] == "serper-key"
    assert '"tbs":"qdr:w"' in seen["body"].replace(" ", "")
    assert '"safe":"active"' in seen["body"].replace(" ", "")

    assert len(hits) == 1
    assert hits[0].title == "Async/Await in Rust"
    assert hits[0].url == "https://www.youtube.com/watch?v=xyz789"
    assert hits[0].thumb_url == "https://i.ytimg.com/vi/xyz789/hqdefault.jpg"
    assert hits[0].duration == "26:10"
    assert hits[0].channel == "Let's Get Rusty"
    assert hits[0].source_name == "YouTube"
    assert hits[0].published == "5 months ago"


def test_video_merge_dedupes_and_backfills(env):
    providers = _fresh("providers")
    merge_mod = _fresh("merge")

    r_brave = providers.EngineResult(
        name="brave",
        ok=True,
        hits=[
            providers.Hit(
                title="Crust of Rust: async/await",
                url="https://www.youtube.com/watch?v=abc123&utm_source=test",
                engine="brave",
                rank=1,
                thumb_url="https://imgs.search.brave.com/t1.jpg",
                duration="",
                channel="",
                views=12000,
                published="3 months ago",
            )
        ],
    )
    r_serper = providers.EngineResult(
        name="serper",
        ok=True,
        hits=[
            providers.Hit(
                title="Crust of Rust: async/await",
                url="https://youtube.com/watch?v=abc123",
                engine="serper",
                rank=1,
                thumb_url="https://i.ytimg.com/vi/abc123/hqdefault.jpg",
                duration="14:28",
                channel="Jon Gjengset",
                views=None,
                published="2026-10-01T00:00:00Z",
            )
        ],
    )
    merged = merge_mod.merge([r_brave, r_serper])
    assert len(merged) == 1
    hit = merged[0]
    assert hit.engines == ["brave", "serper"]
    assert hit.duration == "14:28"
    assert hit.channel == "Jon Gjengset"
    assert hit.views == 12000
    assert hit.thumb_url == "https://imgs.search.brave.com/t1.jpg"
    assert hit.published == "2026-10-01T00:00:00Z"


def test_video_circuit_breaker_isolated_from_other_modes(env):
    providers = _fresh("providers")
    providers.breaker_reset()

    def fail_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    async def _run():
        spec = providers.BY_NAME["brave"]
        opts = providers.QueryOpts()
        async with httpx.AsyncClient(transport=httpx.MockTransport(fail_401)) as client:
            return await providers.run_engine(
                client, spec, "rust async", 10, {"BRAVE_API_KEY": "bad"}, 5.0, opts, mode="videos"
            )

    res = asyncio.run(_run())
    assert not res.ok
    assert providers.breaker_status("brave", mode="videos") is not None
    assert providers.breaker_status("brave", mode="web") is None
    assert providers.breaker_status("brave", mode="images") is None
    assert providers.breaker_status("brave", mode="news") is None
    providers.breaker_reset()


def test_healthz_exposes_video_engines(env):
    env.setenv("BRAVE_API_KEY", "b-key")
    env.setenv("SERPER_API_KEY", "s-key")
    app_mod = _fresh_app()
    client = _SyncASGIClient(app_mod.app)

    r = client.get("/healthz")
    assert r.status_code == 200
    body = r.json()
    assert body["video_engines"] == ["brave", "serper"]

    env.delenv("BRAVE_API_KEY")
    env.delenv("SERPER_API_KEY")
    app_mod = _fresh_app()
    client = _SyncASGIClient(app_mod.app)
    r2 = client.get("/healthz")
    assert r2.status_code == 200
    assert r2.json()["video_engines"] == []


def test_search_and_api_videos_tab_proxied_thumbnails_and_csp(env, monkeypatch):
    env.setenv("BRAVE_API_KEY", "b-key")
    env.setenv("SERPER_API_KEY", "s-key")
    app_mod = _fresh_app()
    providers = sys.modules["providers"]
    thumb_proxy = sys.modules["thumb_proxy"]

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", bypass_breaker=False):
        assert mode == "videos"
        if spec.name == "brave":
            return providers.EngineResult(
                name="brave", ok=True, ms=120,
                hits=[
                    providers.Hit(
                        title="Crust of Rust: async/await",
                        url="https://youtube.com/watch?v=v1",
                        engine="brave", rank=1,
                        thumb_url="https://imgs.search.brave.com/v1.jpg",
                        duration="14:28", channel="Jon Gjengset",
                        published="3 months ago", views=50000,
                    ),
                    providers.Hit(
                        title="Quick Rust Tip",
                        url="https://youtube.com/watch?v=v2",
                        engine="brave", rank=2,
                        thumb_url="https://imgs.search.brave.com/v2.jpg",
                        duration="3:15", channel="Rust Short",
                        published="2 days ago",
                    ),
                ],
            )
        return providers.EngineResult(
            name="serper", ok=True, ms=140,
            hits=[
                providers.Hit(
                    title="Crust of Rust: async/await",
                    url="https://www.youtube.com/watch?v=v1",
                    engine="serper", rank=1,
                    thumb_url="https://i.ytimg.com/vi/v1/hqdefault.jpg",
                    duration="14:28", channel="Jon Gjengset",
                    published="3 months ago",
                ),
                providers.Hit(
                    title="Tokio Runtime Deep Dive",
                    url="https://vimeo.com/12345",
                    engine="serper", rank=2,
                    thumb_url="https://i.vimeocdn.com/video/12345.jpg",
                    duration="41:05", channel="Tokio",
                    published="6 months ago",
                ),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app_mod.app)

    # HTML search page
    resp = client.get("/search?q=rust+async&tab=videos")
    assert resp.status_code == 200
    csp = resp.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "img-src 'self' data:" in csp

    html = resp.text
    assert 'aria-current="page" href="/search?q=rust+async&amp;tab=videos">Videos</a>' in html
    assert '<section class="vgrid" aria-label="Video search results">' in html
    assert "3 videos" in html
    assert "14:28" in html
    assert "Jon Gjengset · youtube.com" in html
    assert "Brave · Google (Serper)" in html
    assert 'aria-label="Domain actions for youtube.com"' in html

    # Every rendered <img> must use a signed /img path, never a raw third-party URL
    img_srcs = re.findall(r'<img\b[^>]*\bsrc="([^"]+)"', html)
    assert len(img_srcs) == 3
    for src in img_srcs:
        unescaped = src.replace("&amp;", "&")
        assert unescaped.startswith("/img?")
        qs = parse_qs(urlsplit(unescaped).query)
        assert thumb_proxy.verify_sig(qs["u"][0], qs["sig"][0])

    # JSON API
    api_resp = client.get("/api/search?q=rust+async&tab=videos")
    assert api_resp.status_code == 200
    payload = api_resp.json()
    assert payload["mode"] == "videos"
    assert payload["ranker"] == "rrf-videos"
    assert len(payload["results"]) == 3
    top = payload["results"][0]
    assert top["title"] == "Crust of Rust: async/await"
    assert top["engines"] == ["brave", "serper"]
    assert top["duration"] == "14:28"
    assert top["channel"] == "Jon Gjengset"
    assert top["views"] == 50000
    assert top["proxy_thumb_url"].startswith("/img?")
    qs = parse_qs(urlsplit(top["proxy_thumb_url"]).query)
    assert thumb_proxy.verify_sig(qs["u"][0], qs["sig"][0])


def test_video_duration_bucket_filtering(env, monkeypatch):
    env.setenv("BRAVE_API_KEY", "b-key")
    app_mod = _fresh_app()
    providers = sys.modules["providers"]

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", bypass_breaker=False):
        return providers.EngineResult(
            name="brave", ok=True, ms=50,
            hits=[
                providers.Hit(title="Short Clip", url="https://youtube.com/watch?v=s1",
                              engine="brave", rank=1, duration="3:45", channel="C1"),
                providers.Hit(title="Medium Talk", url="https://youtube.com/watch?v=m1",
                              engine="brave", rank=2, duration="12:30", channel="C2"),
                providers.Hit(title="Long Lecture", url="https://youtube.com/watch?v=l1",
                              engine="brave", rank=3, duration="45:00", channel="C3"),
                providers.Hit(title="No Duration", url="https://youtube.com/watch?v=n1",
                              engine="brave", rank=4, duration="", channel="C4"),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app_mod.app)

    r_short = client.get("/api/search?q=rust&tab=videos&duration=short")
    assert [h["title"] for h in r_short.json()["results"]] == ["Short Clip"]

    r_med = client.get("/api/search?q=rust&tab=videos&duration=medium")
    assert [h["title"] for h in r_med.json()["results"]] == ["Medium Talk"]

    r_long = client.get("/api/search?q=rust&tab=videos&duration=long")
    assert [h["title"] for h in r_long.json()["results"]] == ["Long Lecture"]

    # HTML preserves duration filter pill active state and URL param
    r_html = client.get("/search?q=rust&tab=videos&duration=short&time=month")
    assert r_html.status_code == 200
    assert "Short Clip" in r_html.text
    assert "Long Lecture" not in r_html.text
    assert '<span class="fdd-lbl">Duration</span> <span class="fdd-val">Short (&lt;5m)</span>' in r_html.text
    assert 'name="duration" value="short"' in r_html.text


def test_video_domain_rules_apply(env, monkeypatch):
    env.setenv("BRAVE_API_KEY", "b-key")
    app_mod = _fresh_app()
    providers = sys.modules["providers"]
    domains_mod = sys.modules["domains"]

    domains_mod.set_rule("blocked.example", "block")
    domains_mod.set_rule("lowered.example", "lower")
    domains_mod.set_rule("pinned.example", "pin")

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts, mode="web", bypass_breaker=False):
        return providers.EngineResult(
            name="brave", ok=True, ms=50,
            hits=[
                providers.Hit(title="Lowered Video", url="https://lowered.example/v1",
                              engine="brave", rank=1, duration="5:00"),
                providers.Hit(title="Blocked Video", url="https://blocked.example/v2",
                              engine="brave", rank=2, duration="6:00"),
                providers.Hit(title="Normal Video", url="https://normal.example/v3",
                              engine="brave", rank=3, duration="7:00"),
                providers.Hit(title="Pinned Video", url="https://pinned.example/v4",
                              engine="brave", rank=4, duration="8:00"),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app_mod.app)

    res = client.get("/api/search?q=rust&tab=videos").json()
    titles = [r["title"] for r in res["results"]]
    assert "Blocked Video" not in titles
    assert titles[0] == "Pinned Video"
    assert titles.index("Normal Video") < titles.index("Lowered Video")
    assert res["blocked_count"] == 1


def test_videos_empty_state_when_no_video_engines_configured(env):
    # Default Firecrawl-only setup: Web, Images, and News work, but zero video engines exist.
    app_mod = _fresh_app()
    client = _SyncASGIClient(app_mod.app)

    r = client.get("/search?q=python&tab=videos")
    assert r.status_code == 200
    html = r.text

    # Dedicated setup card names video-capable engines dynamically from SPECS.
    assert '<section class="setup-card" aria-labelledby="setup-heading">' in html
    assert "Video search needs an API key" in html
    assert "Your current setup covers Web, Images, and News." in html
    assert "Brave" in html and "BRAVE_API_KEY" in html
    assert "Google (Serper)" in html and "SERPER_API_KEY" in html
    assert 'href="/settings/keys?capability=videos">Configure video API keys</a>' in html
    assert 'href="/search?q=python">Search Web instead</a>' in html

    # Dead filters, exports, refresh, diagnostics, and pagination are suppressed.
    assert 'class="filters"' not in html
    assert 'class="fdd' not in html
    assert 'class="exports"' not in html
    assert 'title="Export as RSS"' not in html
    assert 'class="refresh"' not in html
    assert 'class="diag"' not in html
    assert "all 0 engines answered" not in html
    assert '<nav class="pages"' not in html
    assert "page 1 / 1" not in html

    # Footer clarifies tab-scoped vs total configured engines with singular/plural grammar.
    assert "0 video engines · 1 engine total" in html

    # Adding a non-video engine updates total count with plural grammar.
    env.setenv("EXA_API_KEY", "exa-key")
    app_mod = _fresh_app()
    client = _SyncASGIClient(app_mod.app)
    r2 = client.get("/search?q=rust+async&tab=videos")
    assert r2.status_code == 200
    assert "0 video engines · 2 engines total" in r2.text
    assert 'href="/search?q=rust+async">Search Web instead</a>' in r2.text


def test_settings_keys_capability_tags_and_filtering(env):
    app_mod = _fresh_app()
    client = _SyncASGIClient(app_mod.app)

    # Unfiltered /settings/keys shows all engines with capability tags.
    r_all = client.get("/settings/keys")
    assert r_all.status_code == 200
    all_html = r_all.text
    assert 'aria-label="Filter engines by capability"' in all_html
    assert 'href="/settings/keys?capability=videos">Videos</a>' in all_html
    assert 'class="kcaps"' in all_html
    for label in ("Web", "Images", "News", "Videos"):
        assert f'<span class="kcap">{label}</span>' in all_html
    assert "Keenable" in all_html
    assert "Firecrawl" in all_html
    assert "Brave" in all_html
    assert "Google (Serper)" in all_html

    # Capability-filtered /settings/keys?capability=videos surfaces only video-capable engines.
    r_vid = client.get("/settings/keys?capability=videos")
    assert r_vid.status_code == 200
    vid_html = r_vid.text
    assert '<h2 class="srow-title">Brave</h2>' in vid_html
    assert '<h2 class="srow-title">Google (Serper)</h2>' in vid_html
    assert '<h2 class="srow-title">Firecrawl</h2>' not in vid_html
    assert '<h2 class="srow-title">Keenable</h2>' not in vid_html
    assert '<span class="kcap is-match">Videos</span>' in vid_html
    assert 'Showing 2 of 10 engines supporting <b>Videos</b>.' in vid_html
    assert 'href="/settings/keys">Show all engines</a>' in vid_html
    assert 'name="capability" value="videos"' in vid_html

    # Unknown capability parameter falls back safely to unfiltered view.
    r_bad = client.get("/settings/keys?capability=bogus")
    assert r_bad.status_code == 200
    assert '<h2 class="srow-title">Keenable</h2>' in r_bad.text
    assert "Show all engines" not in r_bad.text


def test_zero_result_videos_with_configured_engine_hides_empty_pagination(env, monkeypatch):
    env.setenv("BRAVE_API_KEY", "b-key")
    app_mod = _fresh_app()
    providers = sys.modules["providers"]

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts,
                              mode="web", bypass_breaker=False):
        return providers.EngineResult(name=spec.name, ok=True, ms=42, hits=[])

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app_mod.app)

    r = client.get("/search?q=zzzznonexistent&tab=videos")
    assert r.status_code == 200
    html = r.text
    # Filters, exports, refresh, and diagnostics stay visible when an engine is configured.
    assert 'class="filters"' in html
    assert '<span class="fdd-lbl">Duration</span>' in html
    assert 'title="Export as RSS"' in html
    assert 'class="refresh"' in html
    assert '<details class="diag" open>' in html
    assert "all 1 engine answered" in html
    assert "all 0 engines answered" not in html
    # Empty page-1 pagination is suppressed so mobile never shows "page 1 / 1".
    assert '<nav class="pages"' not in html
    assert "page 1 / 1" not in html
    # Footer reflects 1 video engine (Brave) and 2 total engines (Brave + Firecrawl).
    assert "1 video engine · 2 engines total" in html


def test_answered_guard_when_no_engines_queried(env):
    providers = _fresh("providers")
    render = _fresh("render")
    html = render.results_page(
        q="python", hits=[], page=1, per=10, total_unique=0, elapsed=0.05,
        results=[], engines_on=set(), all_engines=[providers.BY_NAME["brave"]],
        time_range="any", ss="moderate", mode="videos",
    )
    assert "all 0 engines answered" not in html
    assert "no engines queried" in html
    assert '<nav class="pages"' not in html


def test_videos_tabs_search_params_and_shortcut_4(env):
    render = _fresh("render")

    tabs_html = render._tabs("rust async", "month", "strict", mode="web")
    assert 'href="/search?q=rust+async&amp;tab=videos&amp;time=month&amp;ss=strict">Videos</a>' in tabs_html

    params = render._search_params(
        "rust async", {"brave", "serper"}, "month", "strict", 18,
        mode="videos", duration="short",
    )
    assert params["tab"] == "videos"
    assert params["duration"] == "short"

    assert "e.key === '1' || e.key === '2' || e.key === '3' || e.key === '4'" in render.APP_JS
    assert "article.vres" in render.APP_JS


def test_videos_order_verbatim_cache_reuse_and_exports(env, monkeypatch):
    import csv
    import io
    import xml.etree.ElementTree as ET

    env.setenv("BRAVE_API_KEY", "b-key")
    app_mod = _fresh_app()
    providers = sys.modules["providers"]
    calls: list[tuple[str, str]] = []

    async def fake_run_engine(client, spec, query, limit, env_map, timeout, opts,
                              mode="web", bypass_breaker=False):
        calls.append((spec.name, mode))
        return providers.EngineResult(
            name="brave",
            ok=True,
            ms=45,
            hits=[
                providers.Hit(
                    title="Rust async overview",
                    url="https://zeta.example/v1",
                    snippet="Overview of futures.",
                    engine="brave",
                    rank=1,
                    thumb_url="https://imgs.search.brave.com/z1.jpg",
                    duration="8:00",
                    channel="Zeta",
                    views=100,
                    published="10 days ago",
                ),
                providers.Hit(
                    title="Deep dive into rust async",
                    url="https://alpha.example/v2",
                    snippet="Exact match for rust async.",
                    engine="brave",
                    rank=2,
                    thumb_url="https://imgs.search.brave.com/a2.jpg",
                    duration="10:00",
                    channel="Alpha",
                    views=250,
                    published="2 hours ago",
                ),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app_mod.app)

    # Cold request populates cache once.
    r_base = client.get("/api/search?q=rust+async&tab=videos&duration=medium")
    assert r_base.status_code == 200
    assert len(calls) == 1
    assert [x["url"] for x in r_base.json()["results"]] == [
        "https://zeta.example/v1",
        "https://alpha.example/v2",
    ]

    # Switching order and verbatim reuses cached candidates with zero extra upstream calls.
    r_rec = client.get("/api/search?q=rust+async&tab=videos&duration=medium&order=recency")
    assert r_rec.status_code == 200
    assert r_rec.json()["order"] == "recency"
    assert r_rec.json()["cached_age_s"] is not None
    assert [x["url"] for x in r_rec.json()["results"]] == [
        "https://alpha.example/v2",
        "https://zeta.example/v1",
    ]
    assert len(calls) == 1

    r_site = client.get("/api/search?q=rust+async&tab=videos&duration=medium&order=website")
    assert r_site.status_code == 200
    assert [x["url"] for x in r_site.json()["results"]] == [
        "https://alpha.example/v2",
        "https://zeta.example/v1",
    ]
    assert len(calls) == 1

    r_verb = client.get("/api/search?q=rust+async&tab=videos&duration=medium&order=recency&verbatim=1")
    assert r_verb.status_code == 200
    assert r_verb.json()["verbatim"] is True
    assert len(r_verb.json()["results"]) == 2
    assert len(calls) == 1

    # HTML SERP preserves tab=videos, duration, order, and verbatim across export links.
    r_html = client.get("/search?q=rust+async&tab=videos&duration=medium&order=recency&verbatim=1")
    assert r_html.status_code == 200
    for fmt in ("rss", "csv", "json"):
        m = re.search(rf'<a href="([^"]+)" title="Export as {fmt.upper()}">', r_html.text)
        assert m is not None, f"Missing {fmt} export link"
        href = m.group(1).replace("&amp;", "&")
        qs = parse_qs(urlsplit(href).query)
        assert qs["tab"] == ["videos"]
        assert qs["duration"] == ["medium"]
        assert qs["order"] == ["recency"]
        assert qs["verbatim"] == ["1"]
        assert qs["format"] == [fmt]

    # format=rss, format=csv, and format=json all work for Videos mode from cache.
    r_rss = client.get("/search?q=rust+async&tab=videos&duration=medium&order=recency&verbatim=1&format=rss")
    assert r_rss.status_code == 200
    assert r_rss.headers["content-type"].startswith("application/rss+xml")
    rss_root = ET.fromstring(r_rss.text)
    chan_link = rss_root.findtext("./channel/link") or ""
    assert "tab=videos" in chan_link and "duration=medium" in chan_link
    assert "order=recency" in chan_link and "verbatim=1" in chan_link
    assert len(rss_root.findall("./channel/item")) == 2

    r_csv = client.get("/search?q=rust+async&tab=videos&duration=medium&order=recency&verbatim=1&format=csv")
    assert r_csv.status_code == 200
    csv_rows = list(csv.reader(io.StringIO(r_csv.text)))
    assert len(csv_rows) == 3

    r_json = client.get("/search?q=rust+async&tab=videos&duration=medium&order=recency&verbatim=1&format=json")
    assert r_json.status_code == 200
    payload = r_json.json()
    assert payload["mode"] == "videos"
    assert payload["ranker"] == "rrf-videos"
    assert payload["order"] == "recency"
    assert payload["verbatim"] is True
    assert payload["results"][0]["duration"] == "10:00"
    assert payload["results"][0]["channel"] == "Alpha"
    assert payload["results"][0]["views"] == 250
    assert payload["results"][0]["proxy_thumb_url"].startswith("/img?")
    assert len(calls) == 1

