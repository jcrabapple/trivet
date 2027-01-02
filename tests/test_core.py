"""Smoke tests for the parts where a regression is a security problem.

Run with `python3 -m pytest -q`. No network: every engine call is stubbed, and the
tests that touch SQLite use a temporary database.
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Isolate every test from the developer's real config and database."""
    monkeypatch.setenv("TRIVET_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("TRIVET_SECRET_KEY", "test-secret-key-not-real")
    monkeypatch.setenv("TRIVET_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("TRIVET_USER", "admin")
    monkeypatch.setenv("TRIVET_PASS", "hunter2")
    for name in ("KEENABLE_API_KEY", "EXA_API_KEY", "BRAVE_API_KEY", "TAVILY_API_KEY",
                 "SERPER_API_KEY", "LINKUP_API_KEY", "FIRECRAWL_API_KEY", "VALYU_API_KEY",
                 "PARALLEL_API_KEY", "PERPLEXITY_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _fresh(module: str):
    if module in sys.modules:
        del sys.modules[module]
    return importlib.import_module(module)


def _asgi_client(asgi_app):
    import httpx
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=asgi_app),
        base_url="http://testserver",
    )


class _SyncASGIClient:
    """Thin sync wrapper around httpx.AsyncClient + ASGITransport.

    Preserves cookies across requests (AsyncClient clones cookie jars on init)
    and defaults follow_redirects=True for sync route tests.
    """

    def __init__(self, asgi_app):
        import httpx
        self._app = asgi_app
        self.cookies = httpx.Cookies()

    def _request(self, method: str, url: str, **kwargs):
        import asyncio
        kwargs.setdefault("follow_redirects", True)

        async def _send():
            async with _asgi_client(self._app) as client:
                client.cookies.update(self.cookies)
                resp = await client.request(method, url, **kwargs)
                self.cookies = client.cookies
                return resp

        return asyncio.run(_send())

    def get(self, url: str, **kwargs):
        return self._request("GET", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self._request("POST", url, **kwargs)


# --------------------------------------------------------------- startup guards
def test_half_configured_credentials_refuse_to_start(env):
    env.delenv("TRIVET_PASS")
    app = _fresh("app")
    with pytest.raises(SystemExit):
        app._check_auth_config("127.0.0.1")


def test_public_bind_without_credentials_refuses(env):
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    app = _fresh("app")
    with pytest.raises(SystemExit):
        app._check_auth_config("0.0.0.0")


def test_loopback_without_credentials_is_allowed(env):
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    app = _fresh("app")
    app._check_auth_config("127.0.0.1")      # no exception


def test_empty_host_without_credentials_refuses(env):
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    app = _fresh("app")
    with pytest.raises(SystemExit):
        app._check_auth_config("")
    with pytest.raises(SystemExit):
        app._check_auth_config("   ")


def test_asgi_lifespan_refuses_half_configured_credentials(env):
    from fastapi.testclient import TestClient

    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    app = _fresh("app")
    with pytest.raises(RuntimeError, match="half-configured"):
        with TestClient(app.app):
            pass


def test_asgi_lifespan_refuses_unauthenticated_without_bind_host(env):
    from fastapi.testclient import TestClient

    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.delenv("TRIVET_BIND_HOST", raising=False)
    app = _fresh("app")
    with pytest.raises(RuntimeError, match="Refusing to bind"):
        with TestClient(app.app):
            pass


def test_asgi_lifespan_allows_explicit_loopback_and_authenticated(env, capsys):
    from fastapi.testclient import TestClient

    # Explicit loopback TRIVET_BIND_HOST without credentials starts with warning.
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    app = _fresh("app")
    with TestClient(app.app) as client:
        assert client.get("/healthz").status_code == 200
    err = capsys.readouterr().err
    assert err.count("authentication disabled, bound to loopback only") == 1

    # Both credentials set without TRIVET_BIND_HOST starts cleanly.
    env.setenv("TRIVET_USER", "admin")
    env.setenv("TRIVET_PASS", "hunter2")
    env.delenv("TRIVET_BIND_HOST", raising=False)
    auth_app = _fresh("app")
    with TestClient(auth_app.app) as client:
        assert client.get("/healthz").status_code == 200


# ------------------------------------------------------------------ url handling
def test_safe_href_rejects_non_http_schemes(env):
    render = _fresh("render")
    assert render._safe_href("javascript:alert(1)") == "#"
    assert render._safe_href("JaVaScRiPt:alert(1)") == "#"
    assert render._safe_href("data:text/html,x") == "#"
    assert render._safe_href("https://example.com/x") == "https://example.com/x"


def test_engine_payload_drops_unsafe_urls(env):
    providers = _fresh("providers")
    hits = providers._hits([
        {"url": "javascript:alert(1)", "title": "bad"},
        {"url": "data:text/html,x", "title": "bad"},
        {"url": "https://example.com/ok", "title": "good"},
    ], "test")
    assert [h.url for h in hits] == ["https://example.com/ok"]


def test_next_parameter_must_stay_on_site(env):
    app = _fresh("app")
    assert app._safe_next("/search?q=x") == "/search?q=x"
    assert app._safe_next("//evil.com") == "/"
    assert app._safe_next("https://evil.com") == "/"
    assert app._safe_next("/\\evil.com") == "/"
    assert app._safe_next("/path\twith-tab") == "/"


# ----------------------------------------------------------------- key handling
def test_stored_keys_round_trip_and_hide_the_value(env):
    store = _fresh("secrets_store")
    store.save("EXA_API_KEY", "exa-abcdef123456")
    assert store.load()["EXA_API_KEY"] == "exa-abcdef123456"
    status = store.status()["EXA_API_KEY"]
    assert status["last4"] == "3456"
    assert "abcdef" not in str(status)          # the page may only ever see last4


def test_key_ciphertext_is_not_plaintext_on_disk(env):
    store = _fresh("secrets_store")
    store.save("EXA_API_KEY", "exa-abcdef123456")
    import sqlite3
    conn = sqlite3.connect(os.environ["TRIVET_DB"])
    ct = conn.execute("SELECT ciphertext FROM api_keys").fetchone()[0]
    assert b"abcdef" not in bytes(ct)


def test_storing_refuses_without_a_secret(env):
    env.delenv("TRIVET_SECRET_KEY")
    env.delenv("TRIVET_SESSION_SECRET")
    store = _fresh("secrets_store")
    with pytest.raises(store.NoSecret):
        store.save("EXA_API_KEY", "exa-abcdef123456")


def test_keys_are_bound_to_their_name(env):
    """A ciphertext row cannot be moved to another key name."""
    store = _fresh("secrets_store")
    store.save("EXA_API_KEY", "exa-abcdef123456")
    import sqlite3
    conn = sqlite3.connect(os.environ["TRIVET_DB"])
    nonce, ct = conn.execute(
        "SELECT nonce, ciphertext FROM api_keys WHERE name='EXA_API_KEY'").fetchone()
    conn.execute("UPDATE api_keys SET nonce=?, ciphertext=? WHERE name='EXA_API_KEY'",
                 (nonce, ct))
    conn.execute("INSERT INTO api_keys (name, nonce, ciphertext, last4, updated_at) "
                 "VALUES ('BRAVE_API_KEY', ?, ?, '3456', 0)", (nonce, ct))
    conn.commit()
    loaded = store.load()
    assert "EXA_API_KEY" in loaded
    assert "BRAVE_API_KEY" not in loaded       # associated data mismatch


# ------------------------------------------------------------------ cache keys
def test_cache_key_includes_filters_and_policy(env):
    cache = _fresh("cache")
    base = cache.make_key("q", ["exa"], "any", "moderate", 10, "auto")
    assert base != cache.make_key("q", ["exa"], "week", "moderate", 10, "auto")
    assert base != cache.make_key("q", ["exa"], "any", "strict", 10, "auto")
    assert base != cache.make_key("q", ["exa", "brave"], "any", "moderate", 10, "auto")
    assert base != cache.make_key("q", ["exa"], "any", "moderate", 20, "auto")
    assert base == cache.make_key("  q  ", ["exa"], "any", "moderate", 10, "auto")


def test_deep_policy_changes_the_key(env):
    """An 'always' request must not be served a page that skipped the deep engine."""
    cache = _fresh("cache")
    assert (cache.make_key("q", ["exa", "valyu"], "any", "moderate", 10, "always")
            != cache.make_key("q", ["exa", "valyu"], "any", "moderate", 10, "auto"))


# ---------------------------------------------------------------- session tokens
def test_session_token_expiry_and_epoch(env):
    auth = _fresh("auth")
    token = auth.issue_token("admin")
    assert auth.verify_token(token) == "admin"
    env.setenv("TRIVET_SESSION_EPOCH", str(int(__import__("time").time()) + 60))
    assert auth.verify_token(token) is None      # epoch evicts older sessions
    env.delenv("TRIVET_SESSION_EPOCH")
    assert auth.verify_token(token + "x") is None


def test_session_secret_is_generated_and_persisted(env, tmp_path):
    env.delenv("TRIVET_SESSION_SECRET")
    env.setenv("TRIVET_SESSION_SECRET_FILE", str(tmp_path / "secret"))
    auth = _fresh("auth")
    first = auth.session_secret()
    assert first and len(first) > 20
    assert (tmp_path / "secret").stat().st_mode & 0o077 == 0
    assert auth.session_secret() == first        # stable across calls, survives restart


def test_session_secret_caches_file_reads_by_path(env, tmp_path, monkeypatch):
    import builtins
    secret_a = tmp_path / "secret-a"
    secret_b = tmp_path / "secret-b"
    secret_a.write_text("file-secret-alpha\n")
    secret_b.write_text("file-secret-beta\n")

    env.delenv("TRIVET_SESSION_SECRET")
    env.delenv("TRIVET_SESSION_SECRET_FILE", raising=False)
    auth = _fresh("auth")
    monkeypatch.setattr(auth, "SECRET_FILE", str(secret_a))

    opens: list[str] = []
    real_open = builtins.open

    def counting_open(file, *args, **kwargs):
        opens.append(os.fspath(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counting_open)

    # First read hits disk once; subsequent reads for the same path use the cache
    assert auth.session_secret() == "file-secret-alpha"
    assert opens == [str(secret_a)]
    for _ in range(10):
        assert auth.session_secret() == "file-secret-alpha"
    assert opens == [str(secret_a)]

    # Runtime TRIVET_SESSION_SECRET override bypasses the cache immediately
    env.setenv("TRIVET_SESSION_SECRET", "env-override-secret")
    assert auth.session_secret() == "env-override-secret"
    assert opens == [str(secret_a)]

    # Unsetting the env override returns to the cached file secret without re-reading disk
    env.delenv("TRIVET_SESSION_SECRET")
    assert auth.session_secret() == "file-secret-alpha"
    assert opens == [str(secret_a)]

    # Monkeypatching auth.SECRET_FILE to a new path misses the cache and loads the new file
    monkeypatch.setattr(auth, "SECRET_FILE", str(secret_b))
    assert auth.session_secret() == "file-secret-beta"
    assert opens == [str(secret_a), str(secret_b)]
    assert auth.session_secret() == "file-secret-beta"
    assert opens == [str(secret_a), str(secret_b)]


def test_session_secret_caches_generated_and_readonly_fallback(env, tmp_path, monkeypatch):
    import builtins
    secret_path = tmp_path / "generated-secret"
    env.delenv("TRIVET_SESSION_SECRET")
    env.setenv("TRIVET_SESSION_SECRET_FILE", str(secret_path))
    auth = _fresh("auth")

    generated = auth.session_secret()
    assert generated and secret_path.read_text() == generated

    opens: list[str] = []
    real_open = builtins.open

    def counting_open(file, *args, **kwargs):
        opens.append(os.fspath(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", counting_open)
    for _ in range(10):
        assert auth.session_secret() == generated
    assert opens == []

    # Read-only disk fallback also caches in memory so subsequent calls avoid disk probes
    auth_ro = _fresh("auth")
    env.setenv("TRIVET_SESSION_SECRET_FILE", str(tmp_path / "unwritable" / "secret"))

    def failing_open(file, *args, **kwargs):
        opens.append(os.fspath(file))
        raise OSError("read-only")

    def failing_os_open(path, *args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(builtins, "open", failing_open)
    monkeypatch.setattr(os, "open", failing_os_open)

    ro_secret = auth_ro.session_secret()
    assert ro_secret and len(ro_secret) > 20
    after_first = len(opens)
    for _ in range(10):
        assert auth_ro.session_secret() == ro_secret
    assert len(opens) == after_first


# ------------------------------------------------------------- report an issue
def _hit(i, title_len=80, url_len=60):
    from merge import MergedHit
    return MergedHit(url="https://example.com/" + "u" * url_len + str(i),
                     title="T" * title_len + str(i), engines=["exa"], score=0.4,
                     best_rank=1)


class _R:
    def __init__(self, name, ok=True, ms=100):
        self.name, self.ok, self.ms, self.error = name, ok, ms, None


def test_report_url_carries_query_and_results(env):
    import urllib.parse
    render = _fresh("render")
    hits = [_hit(i) for i in range(10)]
    url = render._issue_url("best android browser", hits, page=1, per=10,
                            results=[_R("exa")], engines_on={"exa"},
                            time_range="any", ss="moderate", labels={"exa": "Exa"})
    assert url.startswith("https://github.com/")
    assert "/issues/new?" in url
    assert len(url) <= render.ISSUE_URL_LIMIT
    body = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["body"][0]
    assert "best android browser" in body
    assert body.count('"pos"') == 10
    assert "Exa" in body            # engine labels, not raw names


def test_report_url_shrinks_to_fit(env, monkeypatch):
    """A long query must still produce a usable link, not a broken one."""
    import urllib.parse
    render = _fresh("render")
    monkeypatch.setattr(render, "ISSUE_URL_LIMIT", 1600)
    hits = [_hit(i, 200, 200) for i in range(10)]
    url = render._issue_url("x" * 200, hits, page=1, per=10, results=[_R("exa")],
                            engines_on={"exa"}, time_range="any", ss="moderate")
    assert len(url) <= 1600
    body = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["body"][0]
    assert "**Query:**" in body
    assert "cut to" in body
    assert body.count('"pos"') < 10


def test_report_url_honours_repo_override(env):
    render = _fresh("render")
    url = render._issue_url("q", [_hit(0)], page=1, per=10, results=[_R("exa")],
                            engines_on={"exa"}, time_range="any", ss="moderate",
                            repo="someone/fork")
    assert "github.com/someone/fork/issues/new" in url


# ------------------------------------------------------------------- rate limit
def test_rate_limit_trips_and_recovers(env):
    app = _fresh("app")
    app._RECENT.clear()
    for _ in range(app.RATE_LIMIT):
        assert app._rate_ok("bucket")
    assert not app._rate_ok("bucket")
    assert app._rate_ok("other-bucket")


# --------------------------------------------------- image search & thumb proxy
def test_cache_key_separates_web_and_images(env):
    cache = _fresh("cache")
    web_k = cache.make_key("red panda", ["brave", "serper"], "any", "moderate", 24, "auto", "web")
    img_k = cache.make_key("red panda", ["brave", "serper"], "any", "moderate", 24, "auto", "images")
    assert web_k != img_k


def test_thumb_proxy_signatures_are_bound_to_url_and_secret(env):
    tp = _fresh("thumb_proxy")
    url = "https://imgs.search.brave.com/example/thumb.jpg"
    sig = tp.sign_url(url)
    assert sig and tp.verify_sig(url, sig)
    assert not tp.verify_sig(url + "?x=1", sig)
    assert not tp.verify_sig(url, sig[:-1] + ("0" if sig[-1] != "0" else "1"))
    assert tp.sign_url("javascript:alert(1)") == ""
    assert tp.sign_url("file:///etc/passwd") == ""

    env.setenv("TRIVET_SESSION_SECRET", "rotated-session-secret")
    assert not tp.verify_sig(url, sig)


def test_thumb_proxy_blocks_non_public_ips_and_svg(env):
    import asyncio
    tp = _fresh("thumb_proxy")
    for blocked in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.8",
                    "172.16.5.4", "192.168.1.1", "100.64.0.1", "169.254.1.1",
                    "0.0.0.0"):
        assert not tp.is_public_ip(blocked), blocked
    assert tp.is_public_ip("93.184.216.34")

    with pytest.raises(tp.DisallowedTarget):
        asyncio.run(tp._ensure_public_target("http://127.0.0.1:8952/healthz"))

    # SVG and HTML must be rejected even if upstream lies about Content-Type.
    assert tp.detect_raster_type("image/svg+xml", b"<svg onload=alert(1)>") is None
    assert tp.detect_raster_type("image/png", b"<svg onload=alert(1)>") is None
    assert tp.detect_raster_type("image/jpeg", b"<!doctype html><html>") is None
    assert tp.detect_raster_type("application/octet-stream", b"\xff\xd8\xff\xe0jpeg") == "image/jpeg"
    assert tp.detect_raster_type("image/png", b"\x89PNG\r\n\x1a\nxxxx") == "image/png"


def test_thumb_proxy_blocks_redirect_to_loopback(env):
    import asyncio
    import httpx

    tp = _fresh("thumb_proxy")
    tp._LRU.clear()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:8952/healthz"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    # Stub DNS for the first hop so the test stays offline; hop 2 hits literal loopback.
    async def run():
        orig = tp._ensure_public_target

        async def fake_check(u: str):
            if "public.example" in u:
                return
            await orig(u)

        tp._ensure_public_target = fake_check
        try:
            with pytest.raises(tp.DisallowedTarget):
                await tp.fetch_thumbnail("https://public.example/pic.jpg", client=client)
        finally:
            tp._ensure_public_target = orig
            await client.aclose()

    asyncio.run(run())


def test_thumb_proxy_aborts_non_raster_stream_early(env):
    import asyncio
    import httpx

    tp = _fresh("thumb_proxy")
    tp._LRU.clear()
    tp._LRU_BYTES = 0

    class CountingStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes]):
            self._chunks = chunks
            self.yielded = 0
            self.closed = False

        async def __aiter__(self):
            for chunk in self._chunks:
                self.yielded += 1
                yield chunk

        async def aclose(self):
            self.closed = True

    async def run():
        orig = tp._ensure_public_target

        async def fake_check(u: str):
            return

        tp._ensure_public_target = fake_check
        try:
            for url, ctype, first in (
                ("https://public.example/page.html", "text/html", b"<!doctype html><html><body>" + b"x" * 64),
                ("https://public.example/icon.svg", "image/png", b"<svg xmlns='http://www.w3.org/2000/svg'>" + b" " * 64),
            ):
                stream = CountingStream([first, b"b" * 65536, b"c" * 65536, b"d" * 65536])
                client = httpx.AsyncClient(
                    transport=httpx.MockTransport(
                        lambda req, s=stream, ct=ctype: httpx.Response(
                            200, headers={"Content-Type": ct}, stream=s
                        )
                    )
                )
                try:
                    with pytest.raises(tp.ProxyError, match="unsupported media type"):
                        await tp.fetch_thumbnail(url, client=client)
                finally:
                    await client.aclose()

                assert stream.yielded == 1
                assert stream.closed
                assert url not in tp._LRU
        finally:
            tp._ensure_public_target = orig

    asyncio.run(run())


def test_thumb_proxy_accepts_split_chunks_and_short_raster_bodies(env):
    import asyncio
    import httpx

    tp = _fresh("thumb_proxy")
    tp._LRU.clear()
    tp._LRU_BYTES = 0

    class ChunkedStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes]):
            self._chunks = chunks

        async def __aiter__(self):
            for chunk in self._chunks:
                yield chunk

    async def run():
        orig = tp._ensure_public_target

        async def fake_check(u: str):
            return

        tp._ensure_public_target = fake_check
        try:
            # Valid WebP split into small 4-byte chunks across the 12-byte magic header and 32-byte sniff threshold.
            webp_payload = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 40
            webp_chunks = [webp_payload[i:i + 4] for i in range(0, len(webp_payload), 4)]
            client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        headers={"Content-Type": "application/octet-stream"},
                        stream=ChunkedStream(webp_chunks),
                    )
                )
            )
            try:
                body, media_type = await tp.fetch_thumbnail("https://public.example/split.webp", client=client)
                assert body == webp_payload
                assert media_type == "image/webp"
            finally:
                await client.aclose()

            # Valid raster image shorter than 32 bytes must succeed via the post-loop check.
            short_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
            client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        headers={"Content-Type": "image/png"},
                        stream=ChunkedStream([short_png[:4], short_png[4:]]),
                    )
                )
            )
            try:
                body, media_type = await tp.fetch_thumbnail("https://public.example/tiny.png", client=client)
                assert body == short_png
                assert media_type == "image/png"
            finally:
                await client.aclose()

            # Empty and short non-raster bodies (< 32 bytes) must still be rejected.
            for url, chunks in (
                ("https://public.example/empty.bin", []),
                ("https://public.example/short.html", [b"<html>hi</html>"]),
            ):
                client = httpx.AsyncClient(
                    transport=httpx.MockTransport(
                        lambda req, c=chunks: httpx.Response(
                            200,
                            headers={"Content-Type": "image/png"},
                            stream=ChunkedStream(c),
                        )
                    )
                )
                try:
                    with pytest.raises(tp.ProxyError, match="unsupported media type"):
                        await tp.fetch_thumbnail(url, client=client)
                finally:
                    await client.aclose()
        finally:
            tp._ensure_public_target = orig

    asyncio.run(run())


def test_thumb_proxy_public_only_backend_dns_dedup_keepalive_and_ssrf(env):
    import asyncio
    import socket
    import httpx

    tp = _fresh("thumb_proxy")
    tp._LRU.clear()
    tp._LRU_BYTES = 0

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 48

    async def run():
        seen_paths: list[str] = []

        async def handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    line = await reader.readline()
                    if not line:
                        break
                    req_line = line.decode("ascii", "replace").strip()
                    if not req_line:
                        break
                    parts = req_line.split()
                    path = parts[1] if len(parts) >= 2 else "/"
                    while True:
                        hdr = await reader.readline()
                        if not hdr or hdr in (b"\r\n", b"\n"):
                            break
                    seen_paths.append(path)
                    port = server.sockets[0].getsockname()[1]
                    if path == "/redirect-literal":
                        resp = (
                            f"HTTP/1.1 302 Found\r\n"
                            f"Location: http://127.0.0.1:{port}/secret.png\r\n"
                            f"Content-Length: 0\r\n"
                            f"Connection: keep-alive\r\n\r\n"
                        ).encode("ascii")
                    elif path == "/redirect-rebind":
                        resp = (
                            f"HTTP/1.1 302 Found\r\n"
                            f"Location: http://rebind.public.test:{port}/secret.png\r\n"
                            f"Content-Length: 0\r\n"
                            f"Connection: keep-alive\r\n\r\n"
                        ).encode("ascii")
                    else:
                        resp = (
                            f"HTTP/1.1 200 OK\r\n"
                            f"Content-Type: image/png\r\n"
                            f"Content-Length: {len(png_bytes)}\r\n"
                            f"Connection: keep-alive\r\n\r\n"
                        ).encode("ascii") + png_bytes
                    writer.write(resp)
                    await writer.drain()
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(handle_conn, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        client = tp._client()
        assert tp._uses_public_only_backend(client)
        mock_client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda req: httpx.Response(200))
        )
        mounted_client = httpx.AsyncClient(
            transport=client._transport,
            mounts={"http://": httpx.AsyncHTTPTransport()},
        )
        assert not tp._uses_public_only_backend(mock_client)
        assert not tp._uses_public_only_backend(mounted_client)
        await mock_client.aclose()
        await mounted_client.aclose()

        # Route the synthetic public IP 93.184.216.34 to our local loopback server
        # inside the inner backend while leaving is_public_ip() completely unmodified.
        backend = client._transport._pool._network_backend
        real_inner = backend._inner

        class _LoopbackRedirectInner:
            async def connect_tcp(self, host, p, **kw):
                target = "127.0.0.1" if host == "93.184.216.34" else host
                return await real_inner.connect_tcp(target, p, **kw)

            def __getattr__(self, name):
                return getattr(real_inner, name)

        backend._inner = _LoopbackRedirectInner()

        loop = asyncio.get_running_loop()
        orig_getaddrinfo = loop.getaddrinfo
        dns_calls: list[str] = []

        async def fake_getaddrinfo(host, p, *args, **kwargs):
            dns_calls.append(host)
            if host == "cdn.public.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
            if host == "rebind.public.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            if host == "mixed.public.test":
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", p)),
                ]
            return await orig_getaddrinfo(host, p, *args, **kwargs)

        loop.getaddrinfo = fake_getaddrinfo
        try:
            # 1. Cold fetch: exactly 1 DNS lookup (inside _PublicOnlyBackend, no duplicate pre-flight).
            body1, mt1 = await tp.fetch_thumbnail(
                f"http://cdn.public.test:{port}/thumb/1.png", client=client
            )
            assert body1 == png_bytes and mt1 == "image/png"
            assert dns_calls == ["cdn.public.test"]

            # 2. Warm keep-alive reuse for a different uncached URL on same host: 0 extra DNS lookups.
            body2, mt2 = await tp.fetch_thumbnail(
                f"http://cdn.public.test:{port}/thumb/2.png", client=client
            )
            assert body2 == png_bytes and mt2 == "image/png"
            assert dns_calls == ["cdn.public.test"]

            # 3. Direct DNS-rebinding / mixed-answer rejection inside _PublicOnlyBackend.
            with pytest.raises(tp.DisallowedTarget):
                await tp.fetch_thumbnail(
                    f"http://rebind.public.test:{port}/secret.png", client=client
                )
            with pytest.raises(tp.DisallowedTarget):
                await tp.fetch_thumbnail(
                    f"http://mixed.public.test:{port}/secret.png", client=client
                )

            # 4. Redirect to literal loopback IP is blocked synchronously on hop 2.
            with pytest.raises(tp.DisallowedTarget):
                await tp.fetch_thumbnail(
                    f"http://cdn.public.test:{port}/redirect-literal", client=client
                )

            # 5. Redirect to hostname resolving to loopback is blocked by _PublicOnlyBackend.
            with pytest.raises(tp.DisallowedTarget):
                await tp.fetch_thumbnail(
                    f"http://cdn.public.test:{port}/redirect-rebind", client=client
                )

            assert "/secret.png" not in seen_paths
        finally:
            loop.getaddrinfo = orig_getaddrinfo
            await client.aclose()
            tp._CLIENT = None
            server.close()
            await server.wait_closed()

    asyncio.run(run())


def test_thumb_proxy_coalesces_concurrent_misses_and_survives_cancellation(env):
    import asyncio
    import httpx

    tp = _fresh("thumb_proxy")
    tp._LRU.clear()
    tp._LRU_BYTES = 0

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 48

    async def run():
        orig = tp._ensure_public_target

        async def fake_check(u: str):
            return

        tp._ensure_public_target = fake_check
        loop = asyncio.get_running_loop()
        unhandled: list[dict] = []
        orig_exc_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda _loop, ctx: unhandled.append(ctx))
        try:
            # 1. 12 concurrent identical misses fire exactly 1 upstream GET.
            gate = asyncio.Event()
            started = asyncio.Event()
            calls = 0

            async def handler_coalesce(req: httpx.Request) -> httpx.Response:
                nonlocal calls
                calls += 1
                started.set()
                await gate.wait()
                return httpx.Response(200, headers={"Content-Type": "image/png"}, content=png_bytes)

            client = httpx.AsyncClient(transport=httpx.MockTransport(handler_coalesce))
            try:
                url = "https://public.example/coalesce.png"
                tasks = [asyncio.create_task(tp.fetch_thumbnail(url, client=client)) for _ in range(12)]
                await started.wait()
                gate.set()
                results = await asyncio.gather(*tasks)
                assert calls == 1
                assert all(r == (png_bytes, "image/png") for r in results)
                await asyncio.sleep(0)
                assert not tp._inflight()
            finally:
                await client.aclose()

            # 2. Cancelling one waiter does not abort other waiters.
            gate2 = asyncio.Event()
            started2 = asyncio.Event()
            calls2 = 0

            async def handler_cancel(req: httpx.Request) -> httpx.Response:
                nonlocal calls2
                calls2 += 1
                started2.set()
                await gate2.wait()
                return httpx.Response(200, headers={"Content-Type": "image/png"}, content=png_bytes)

            client2 = httpx.AsyncClient(transport=httpx.MockTransport(handler_cancel))
            try:
                url2 = "https://public.example/cancel-survivor.png"
                t1 = asyncio.create_task(tp.fetch_thumbnail(url2, client=client2))
                t2 = asyncio.create_task(tp.fetch_thumbnail(url2, client=client2))
                t3 = asyncio.create_task(tp.fetch_thumbnail(url2, client=client2))
                await started2.wait()
                t1.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await t1
                gate2.set()
                assert await t2 == (png_bytes, "image/png")
                assert await t3 == (png_bytes, "image/png")
                assert calls2 == 1
                await asyncio.sleep(0)
                assert not tp._inflight()
            finally:
                await client2.aclose()

            # 3. Error propagation to all waiters, immediate cleanup, and retryability.
            gate3 = asyncio.Event()
            started3 = asyncio.Event()
            calls3 = 0

            async def handler_flaky(req: httpx.Request) -> httpx.Response:
                nonlocal calls3
                calls3 += 1
                if calls3 == 1:
                    started3.set()
                    await gate3.wait()
                    return httpx.Response(502, content=b"bad gateway")
                return httpx.Response(200, headers={"Content-Type": "image/png"}, content=png_bytes)

            client3 = httpx.AsyncClient(transport=httpx.MockTransport(handler_flaky))
            try:
                url3 = "https://public.example/flaky.png"
                w = [asyncio.create_task(tp.fetch_thumbnail(url3, client=client3)) for _ in range(4)]
                await started3.wait()
                gate3.set()
                outcomes = await asyncio.gather(*w, return_exceptions=True)
                assert calls3 == 1
                assert all(isinstance(o, tp.ProxyError) for o in outcomes)
                await asyncio.sleep(0)
                assert not tp._inflight()

                # Subsequent retry succeeds cleanly.
                assert await tp.fetch_thumbnail(url3, client=client3) == (png_bytes, "image/png")
                assert calls3 == 2
            finally:
                await client3.aclose()

            # 4. All waiters cancelling on a failing fetch leaves no unhandled task exception.
            gate4 = asyncio.Event()
            started4 = asyncio.Event()

            async def handler_orphan_fail(req: httpx.Request) -> httpx.Response:
                started4.set()
                await gate4.wait()
                return httpx.Response(500, content=b"error")

            client4 = httpx.AsyncClient(transport=httpx.MockTransport(handler_orphan_fail))
            try:
                url4 = "https://public.example/orphan-fail.png"
                o1 = asyncio.create_task(tp.fetch_thumbnail(url4, client=client4))
                o2 = asyncio.create_task(tp.fetch_thumbnail(url4, client=client4))
                await started4.wait()
                o1.cancel()
                o2.cancel()
                await asyncio.gather(o1, o2, return_exceptions=True)
                gate4.set()
                # Let the orphaned background task finish and run its done callback.
                for _ in range(5):
                    await asyncio.sleep(0.01)
                assert not tp._inflight()
                assert not unhandled
            finally:
                await client4.aclose()
        finally:
            loop.set_exception_handler(orig_exc_handler)
            tp._ensure_public_target = orig

    asyncio.run(run())


def test_image_merge_dedupes_on_image_url_and_upgrades_thumbnail(env):
    providers = _fresh("providers")
    merge_mod = _fresh("merge")
    r_firecrawl = providers.EngineResult("firecrawl", ok=True, hits=[
        providers.Hit(title="Red Panda", url="https://zoo.example/gallery",
                      image_url="https://zoo.example/img/1.jpg",
                      thumb_url="https://zoo.example/img/1.jpg", engine="firecrawl", rank=1),
        providers.Hit(title="Red Panda Two", url="https://zoo.example/gallery",
                      image_url="https://zoo.example/img/2.jpg",
                      thumb_url="https://zoo.example/img/2.jpg", engine="firecrawl", rank=2),
    ])
    r_serper = providers.EngineResult("serper", ok=True, hits=[
        providers.Hit(title="Red Panda", url="https://mirror.example/post",
                      image_url="https://zoo.example/img/1.jpg?utm_source=x",
                      thumb_url="https://encrypted-tbn0.gstatic.com/images?q=tbn:1",
                      width=1600, height=1200, engine="serper", rank=1),
    ])
    merged = merge_mod.merge([r_firecrawl, r_serper])
    assert len(merged) == 2                  # gallery page kept both distinct images
    top = merged[0]
    assert top.agreement == 2                # same image fused across engines
    assert "gstatic.com" in top.thumb_url    # upgraded from origin image to CDN thumbnail
    assert (top.width, top.height) == (1600, 1200)


def test_image_results_page_uses_same_origin_proxy_urls(env):
    providers = _fresh("providers")
    merge_mod = _fresh("merge")
    render = _fresh("render")
    hit = merge_mod.MergedHit(
        title="Red Panda",
        url="https://safeworldwide.org/red-panda/",
        image_url="https://safeworldwide.org/panda.jpg",
        thumb_url="https://imgs.search.brave.com/thumb.jpg",
        width=1200, height=800,
        engines=["brave", "serper"], score=0.032, best_rank=1,
    )
    specs = [s for s in providers.SPECS if s.image_fn is not None]
    html = render.results_page(
        q="red panda", hits=[hit], page=1, per=24, total_unique=1, elapsed=0.42,
        results=[_R("brave"), _R("serper")], engines_on={"brave", "serper"},
        all_engines=specs, time_range="any", ss="moderate", mode="images",
    )
    assert 'src="/img?u=https%3A%2F%2Fimgs.search.brave.com%2Fthumb.jpg&amp;sig=' in html
    assert 'src="https://' not in html       # strict CSP: no direct remote <img src>
    assert "1 image" in html                 # singular grammar check
    assert "1200×800" in html
    assert 'href="/search?q=red+panda"' in html   # Web tab drops per-tab engine narrowing


def test_img_route_requires_auth_and_valid_hmac(env, monkeypatch):
    import base64

    tp = _fresh("thumb_proxy")
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)
    target = "https://imgs.search.brave.com/sample.jpg"
    sig = tp.sign_url(target)

    # Unauthenticated request redirects to login.
    unauth = client.get(f"/img?u={target}&sig={sig}", follow_redirects=False)
    assert unauth.status_code == 303

    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    bad = client.get(f"/img?u={target}&sig={'0' * 24}", headers=hdrs)
    assert bad.status_code == 403

    async def fake_fetch(url, client=None):
        return b"\xff\xd8\xff\xe0fakejpeg", "image/jpeg"

    monkeypatch.setattr(app_mod.thumb_proxy, "fetch_thumbnail", fake_fetch)
    good = client.get(f"/img?u={target}&sig={sig}", headers=hdrs)
    assert good.status_code == 200
    assert good.headers["content-type"] == "image/jpeg"
    assert "sandbox" in good.headers["content-security-policy"]


# ------------------------------------------------------------------ news search
def test_news_date_parsing_handles_all_engine_formats(env):
    from datetime import datetime, timezone
    providers = _fresh("providers")
    ref = datetime(2026, 11, 11, 6, 0, 0, tzinfo=timezone.utc).timestamp()

    # Exa ISO with Z
    exa_h = providers.parse_age_hours("2026-11-10T18:00:00.000Z", now=ref)
    assert exa_h == pytest.approx(12.0)
    assert providers.fmt_news_age("2026-11-10T18:00:00.000Z", now=ref) == "12h ago"

    # Brave naive ISO page_age
    brave_h = providers.parse_age_hours("2026-11-10T12:00:00", now=ref)
    assert brave_h == pytest.approx(18.0)

    # Tavily RFC-2822
    tav_h = providers.parse_age_hours("Tue, 10 Nov 2026 06:00:00 GMT", now=ref)
    assert tav_h == pytest.approx(24.0)

    # Serper / Firecrawl relative strings
    assert providers.parse_age_hours("17 hours ago", now=ref) == pytest.approx(17.0)
    assert providers.fmt_news_age("45 minutes ago", now=ref) == "45m ago"
    assert providers.fmt_news_age("5 days ago", now=ref) == "5d ago"
    assert providers.fmt_news_age("2026-08-16T23:02:32.000Z", now=ref) == "16 Aug 2026"

    # Future clock skew is clamped to 0 rather than going negative.
    assert providers.parse_age_hours("2026-11-11T08:00:00Z", now=ref) == 0.0


def test_news_ranker_prefers_fresh_stories_and_consensus(env):
    merge_mod = _fresh("merge")
    app_mod = _fresh("app")

    stale_exa = merge_mod.MergedHit(
        title="Kernel 7.2 Released", url="https://9to5linux.com/lk72",
        engines=["exa"], score=1 / 61, best_rank=1,
        published="2026-08-16T23:02:32.000Z",
    )
    fresh_serper = merge_mod.MergedHit(
        title="Breaking Kernel Fix", url="https://phoronix.com/news/fix",
        engines=["serper"], score=1 / 61, best_rank=1,
        published="6 hours ago", source_name="Phoronix",
    )
    consensus_recent = merge_mod.MergedHit(
        title="Major Maintainer Update", url="https://lwn.net/Articles/1",
        engines=["brave", "serper"], score=2 / 62, best_rank=2,
        published="2 days ago", source_name="LWN.net",
    )
    ranked = app_mod._order_news([stale_exa, fresh_serper, consensus_recent])
    urls = [r.hit.url for r in ranked]
    assert urls[0] == "https://lwn.net/Articles/1"
    assert urls[1] == "https://phoronix.com/news/fix"
    assert urls[2] == "https://9to5linux.com/lk72"


def test_order_images_rules_reputation_size_and_tiny_icons(env):
    merge_mod = _fresh("merge")
    rep_mod = _fresh("reputation")
    qp_mod = _fresh("query_parser")
    app_mod = _fresh("app")

    blocked = merge_mod.MergedHit(
        title="Blocked", url="https://blocked.example/a.jpg",
        score=0.090, best_rank=1, width=1200, height=800,
    )
    pinned_low = merge_mod.MergedHit(
        title="Pinned", url="https://pinned.example/b.jpg",
        score=0.005, best_rank=5, width=1200, height=800,
        published="2020-01-01T00:00:00Z",
    )
    normal_high = merge_mod.MergedHit(
        title="Normal", url="https://normal.example/c.jpg",
        score=0.050, best_rank=1, width=1200, height=800,
        published="2020-01-01T00:00:00Z",
    )
    tiny_icon = merge_mod.MergedHit(
        title="Tiny", url="https://tiny.example/icon.png",
        score=0.050, best_rank=1, width=64, height=64,
    )
    unknown_dims = merge_mod.MergedHit(
        title="UnknownDims", url="https://unknown.example/d.jpg",
        score=0.050, best_rank=2, width=0, height=0,
    )
    raised_list_flagged = merge_mod.MergedHit(
        title="RaisedList", url="https://listflag.example/e.jpg",
        score=0.020, best_rank=3, width=1200, height=800,
    )
    raised_adguard_flagged = merge_mod.MergedHit(
        title="RaisedAdguard", url="https://agflag.example/f.jpg",
        score=0.020, best_rank=4, width=1200, height=800,
    )

    user_rules = {
        "blocked.example": "block",
        "pinned.example": "pin",
        "listflag.example": "raise",
        "agflag.example": "raise",
    }
    reps = {
        "listflag.example": rep_mod.Reputation("listflag.example", category="spam", source="list"),
        "agflag.example": rep_mod.Reputation("agflag.example", category="spam", source="adguard"),
    }
    # Image queries must ignore after:/before: date bounds even when hit.published is set.
    parsed = qp_mod.parse("cats after:2025-01-01")

    ranked = app_mod._order_images(
        [blocked, pinned_low, normal_high, tiny_icon, unknown_dims,
         raised_list_flagged, raised_adguard_flagged],
        reps=reps, user_rules=user_rules, parsed_query=parsed,
    )
    by_url = {r.hit.url: r for r in ranked}
    urls = [r.hit.url for r in ranked]

    assert "https://blocked.example/a.jpg" not in by_url
    # Pin-first sorting puts pinned_low ahead of higher-scoring normal_high.
    assert urls[0] == "https://pinned.example/b.jpg"
    assert by_url["https://pinned.example/b.jpg"].score == pytest.approx(0.025)
    # Normal (best_rank=1) beats unknown_dims (best_rank=2, no tiny penalty) which beats tiny_icon (-0.004).
    assert urls[1] == "https://normal.example/c.jpg"
    assert urls[2] == "https://unknown.example/d.jpg"
    assert by_url["https://unknown.example/d.jpg"].score == pytest.approx(0.050)
    assert urls[3] == "https://tiny.example/icon.png"
    assert by_url["https://tiny.example/icon.png"].score == pytest.approx(0.046)
    # List-sourced reputation flag is exempt for raised domain; adguard-sourced flag is still penalized.
    assert by_url["https://listflag.example/e.jpg"].score == pytest.approx(0.032)
    assert by_url["https://agflag.example/f.jpg"].score == pytest.approx(0.026)

    # img_size filter excludes small and unknown-dimension images.
    large_only = app_mod._order_images(
        [normal_high, tiny_icon, unknown_dims], img_size="large",
    )
    assert [r.hit.url for r in large_only] == ["https://normal.example/c.jpg"]


def test_order_news_rules_reputation_date_bounds_and_recency(env, monkeypatch):
    merge_mod = _fresh("merge")
    rep_mod = _fresh("reputation")
    qp_mod = _fresh("query_parser")
    app_mod = _fresh("app")

    now_calls = 0
    fixed_now = 1_760_000_000.0

    def fake_time():
        nonlocal now_calls
        now_calls += 1
        return fixed_now

    monkeypatch.setattr(app_mod.time, "time", fake_time)

    blocked = merge_mod.MergedHit(
        title="Blocked", url="https://blocked.example/1",
        score=0.090, best_rank=1, published="1 hour ago",
    )
    too_old = merge_mod.MergedHit(
        title="TooOld", url="https://old.example/2",
        score=0.080, best_rank=1, published="2020-01-01T00:00:00Z",
    )
    pinned_list_flagged = merge_mod.MergedHit(
        title="Pinned", url="https://pinned.example/3",
        score=0.005, best_rank=5, published=None,
    )
    fresh = merge_mod.MergedHit(
        title="Fresh", url="https://fresh.example/4",
        score=0.020, best_rank=2, published="36 hours ago",
    )
    flagged_adguard = merge_mod.MergedHit(
        title="Flagged", url="https://flagged.example/5",
        score=0.020, best_rank=1, published="36 hours ago",
    )

    user_rules = {
        "blocked.example": "block",
        "pinned.example": "pin",
    }
    reps = {
        "pinned.example": rep_mod.Reputation("pinned.example", category="malware", source="list"),
        "flagged.example": rep_mod.Reputation("flagged.example", category="malware", source="adguard"),
    }
    parsed = qp_mod.parse("kernel after:2024-01-01")

    ranked = app_mod._order_news(
        [blocked, too_old, pinned_list_flagged, fresh, flagged_adguard],
        reps=reps, user_rules=user_rules, parsed_query=parsed,
    )
    by_url = {r.hit.url: r for r in ranked}
    urls = [r.hit.url for r in ranked]

    # time.time() is captured once per _order_news call.
    assert now_calls == 1
    assert "https://blocked.example/1" not in by_url
    assert "https://old.example/2" not in by_url
    # Pin-first beats fresh; list-source malware flag is exempt on pinned domain; unknown age adds 0.0015.
    assert urls == [
        "https://pinned.example/3",
        "https://fresh.example/4",
        "https://flagged.example/5",
    ]
    assert by_url["https://pinned.example/3"].score == pytest.approx(0.005 + 0.020 + 0.0015)
    # 36h age -> 0.018 / (1 + 36/36) = 0.009 recency bonus.
    assert by_url["https://fresh.example/4"].score == pytest.approx(0.020 + 0.009)
    # Adguard malware penalty (-0.010) applies to flagged.example.
    assert by_url["https://flagged.example/5"].score == pytest.approx(0.020 + 0.009 - 0.010)


def test_strip_leading_title_cleans_duplicated_headlines(env):
    providers = _fresh("providers")
    title = "Longtime Linux Developer Steps Down From Some Roles"
    raw = "Longtime Linux Developer Steps Down From Some Roles Written by Michael Larabel"
    assert providers._strip_leading_title(raw, title) == "Written by Michael Larabel"


def test_news_results_page_is_text_only_with_outlet_and_tabs(env):
    providers = _fresh("providers")
    merge_mod = _fresh("merge")
    render = _fresh("render")
    hit = merge_mod.MergedHit(
        title="Longtime Linux Developer Steps Down",
        url="https://www.phoronix.com/news/example",
        snippet="Written by Michael Larabel in Linux Kernel.",
        engines=["brave", "serper"], score=0.032, best_rank=1,
        published="5 hours ago", source_name="Phoronix",
    )
    specs = [s for s in providers.SPECS if s.news_fn is not None]
    html = render.results_page(
        q="linux kernel", hits=[hit], page=1, per=10, total_unique=1, elapsed=0.88,
        results=[_R("brave"), _R("serper")], engines_on={"brave", "serper"},
        all_engines=specs, time_range="any", ss="moderate", mode="news",
    )
    assert "<img " not in html                   # text-only: no thumbnails rendered
    assert '<span class="outlet">Phoronix</span>' in html
    assert "phoronix.com" in html
    assert "5h ago" in html
    assert "1 article" in html
    assert 'name="tab" value="news"' in html
    assert 'aria-current="page" href="/search?q=linux+kernel&amp;tab=news">News</a>' in html


def test_news_cache_ttl_expires_before_web_ttl(env):
    import sqlite3
    import time
    cache = _fresh("cache")
    k = cache.make_key("linux", ["brave"], "any", "moderate", 10, "auto", "news")
    cache.put(k, "linux", {"v": 4, "merged": [], "engines": []})
    with sqlite3.connect(cache.CACHE_PATH) as conn:
        conn.execute("UPDATE queries SET created_at = ? WHERE key = ?",
                     (time.time() - 420, k))  # 7 minutes old
    assert cache.get(k, ttl=cache.NEWS_TTL_SECONDS) is None   # > 5m news TTL
    assert cache.get(k) is not None                           # < 15m web TTL


# --------------------------------------------------------------- web ranker v2
def test_clean_preserves_snake_case_and_unwraps_google_redirects(env):
    providers = _fresh("providers")
    assert "create_task" in providers._clean("Use **asyncio.create_task()** and _italic_ text")
    assert "client_max_body_size" in providers._clean("Set `client_max_body_size` in nginx")

    hits = providers._hits([
        {"url": "https://www.google.com/url?opi=1&q=CAES_opaque_blob", "title": "junk"},
        {"url": "https://www.google.com/url?q=https://example.org/guide", "title": "real"},
    ], "serper")
    assert [h.url for h in hits] == ["https://example.org/guide"]


def test_gov_edu_suffixes_match_and_personal_edu_mirrors_are_discounted(env):
    ranking = _fresh("ranking")
    terms = ranking.query_terms("rust ownership and borrowing")
    nps, _, _ = ranking._domain_prior("nps.gov", "https://www.nps.gov/shen/index.htm",
                                      query="shenandoah national park")
    pmc, _, _ = ranking._domain_prior("pmc.ncbi.nlm.nih.gov",
                                      "https://pmc.ncbi.nlm.nih.gov/articles/PMC4421632",
                                      query="creatine kidneys")
    rust_doc, _, _ = ranking._domain_prior("doc.rust-lang.org",
                                           "https://doc.rust-lang.org/book/ch04-00.html",
                                           query="rust ownership and borrowing", terms=terms)
    mit_mirror, _, _ = ranking._domain_prior("web.mit.edu",
                                             "https://web.mit.edu/rust-lang_v1.25/book.html",
                                             query="rust ownership and borrowing", terms=terms)
    assert nps >= 0.80
    assert pmc >= 0.80          # numeric PMC ID must not subtract from .gov prior
    assert rust_doc > mit_mirror


def test_subject_docs_outrank_qa_and_random_github_blobs(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")
    q = "fastapi background tasks"
    official = merge_mod.MergedHit(
        title="Background Tasks - FastAPI",
        url="https://fastapi.tiangolo.com/tutorial/background-tasks",
        snippet="Create background tasks to be run after returning a response.",
        engines=["keenable", "exa", "brave", "serper"], score=0.065, best_rank=1,
        sources=[{"e": "keenable", "r": 1}, {"e": "exa", "r": 1},
                 {"e": "brave", "r": 1}, {"e": "serper", "r": 1}],
    )
    so_post = merge_mod.MergedHit(
        title="FastAPI asynchronous background tasks blocks other requests?",
        url="https://stackoverflow.com/questions/67599119/fastapi-background-tasks",
        snippet="Why do FastAPI background tasks block?",
        engines=["keenable", "exa", "brave", "serper"], score=0.062, best_rank=2,
        sources=[{"e": "keenable", "r": 2}, {"e": "exa", "r": 2},
                 {"e": "brave", "r": 3}, {"e": "serper", "r": 2}],
    )
    gh_blob = merge_mod.MergedHit(
        title="9-fastapi-background-tasks/index.mdx",
        url="https://github.com/someone/tutorials/blob/main/docs/fastapi-background-tasks.mdx",
        snippet="FastAPI background tasks tutorial.",
        engines=["exa"], score=0.015, best_rank=5,
        sources=[{"e": "exa", "r": 5}],
    )
    ordered = [r.hit.url for r in ranking.rank([so_post, gh_blob, official], q)]
    assert ordered == [official.url, so_post.url, gh_blob.url]


def test_vendor_blogs_are_topic_gated_and_short_tokens_require_word_boundaries(env):
    ranking = _fresh("ranking")
    # 'ai' must not match 'said', 'domain', or 'contain'
    terms = ranking.query_terms("ai code")
    assert ranking._coverage(terms, "He said the main domain may contain data") == 0.0
    # symmetric plural matching: 'kidneys' matches 'kidney'
    assert ranking._coverage(["kidneys"], "creatine monohydrate and kidney function") == 1.0

    # Cloudflare blog gets a strong boost on Cloudflare queries, modest on unrelated AI queries
    cf_on, _, _ = ranking._domain_prior("blog.cloudflare.com",
                                        "https://blog.cloudflare.com/cloudflare-tunnel",
                                        query="cloudflare tunnel ingress")
    cf_off, _, _ = ranking._domain_prior("blog.cloudflare.com",
                                         "https://blog.cloudflare.com/ai-code-review",
                                         query="ai code review tools")
    assert cf_on > cf_off + 0.40

    # Exact-match SEO domains on generic words must not get a brand-ownership boost
    seo_vpn, _, _ = ranking._domain_prior("thebestvpn.com",
                                          "https://thebestvpn.com/best-vpns-android/",
                                          query="best vpn for android",
                                          terms=ranking.query_terms("best vpn for android"),
                                          intent="tech", choice=True)
    assert seo_vpn == 0.0


def test_exact_entity_projects_outrank_alternate_spelling_reference_pages(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")
    terms = ranking.query_terms("kyllene")

    exact_repo, _, _ = ranking._domain_prior(
        "github.com", "https://github.com/savy-91/kyllene", terms=terms, agreement=1)
    owner_only, _, _ = ranking._domain_prior(
        "github.com", "https://github.com/kyllene/herald", terms=terms, agreement=1)
    owner_consensus, _, _ = ranking._domain_prior(
        "github.com", "https://github.com/kyllene/herald", terms=terms, agreement=2)
    official, _, _ = ranking._domain_prior(
        "kyllene.app", "https://kyllene.app", terms=terms)
    spelling_match, _, _ = ranking._domain_prior(
        "en.wikipedia.org", "https://en.wikipedia.org/wiki/Kyllene", terms=terms)
    spelling_mismatch, _, _ = ranking._domain_prior(
        "en.wikipedia.org", "https://en.wikipedia.org/wiki/Cyllene_(nymph)", terms=terms)
    assert exact_repo == 1.0
    assert owner_only == 0.42
    assert owner_consensus == 0.62
    assert official == 0.72
    assert spelling_match == 0.80
    assert spelling_mismatch == 0.10

    def hit(title, url, score, rank, engines):
        return merge_mod.MergedHit(
            title=title, url=url, snippet="Kyllene is an unofficial Android client for Hermes Agent.",
            engines=engines, score=score, best_rank=rank,
            sources=[{"e": name, "r": rank} for name in engines])

    wiki = hit("Cyllene (nymph)", "https://en.wikipedia.org/wiki/Cyllene_(nymph)",
               0.06377, 1, ["keenable", "exa", "brave"])
    official_hit = hit("Kyllene: the Hermes Agent app for Android", "https://kyllene.app",
                       0.03227, 1, ["exa"])
    repo = hit("GitHub - savy-91/kyllene: Unofficial Android client for Hermes Agent.",
               "https://github.com/savy-91/kyllene", 0.01587, 3, ["serper"])
    redirected_repo = hit("GitHub - Giton22/kyllene: Unofficial Android client for Hermes Agent.",
                          "https://github.com/Giton22/kyllene", 0.01613, 2, ["serper"])
    ordered = ranking.rank([wiki, official_hit, repo, redirected_repo], "kyllene")
    assert ordered[0].hit.url == "https://kyllene.app"
    assert {r.hit.url for r in ordered[1:3]} == {repo.url, redirected_repo.url}
    assert ordered[3].hit.url == wiki.url


# ------------------------------------------------------------------ autosuggest
def test_serper_suggestions_are_clean_deduplicated_limited_and_cached(env):
    import asyncio
    import httpx
    suggest = _fresh("suggest")
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        assert request.headers["X-API-KEY"] == "test-serper-key"
        return httpx.Response(200, json={"suggestions": [
            {"value": "fastapi back"},
            {"value": "  fastapi   background tasks  "},
            {"value": "fastapi background tasks"},
            {"value": "fastapi backend"},
            {"value": "fastapi background task vs celery"},
            {"value": "fastapi backend structure"},
            {"value": "fastapi async background"},
            {"value": "fastapi background worker"},
            {"value": "fastapi background asyncio"},
            {"value": "fastapi extra suggestion"},
            {"value": 42}, "junk",
        ]})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            first = await suggest.get(client, "  fastapi   back ", "test-serper-key")
            second = await suggest.get(client, "FASTAPI BACK", "test-serper-key")
            return first, second

    first, second = asyncio.run(exercise())
    assert first == second
    assert first[0] == "fastapi background tasks"
    assert len(first) == 8
    assert calls == 1                         # normalized, case-folded cache hit


def test_serper_suggestion_failures_are_not_cached(env):
    import asyncio
    import httpx
    suggest = _fresh("suggest")
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, json={"message": "temporary"})
        return httpx.Response(200, json={"suggestions": [{"value": "fastapi background"}]})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(httpx.HTTPStatusError):
                await suggest.get(client, "fastapi", "test-serper-key")
            return await suggest.get(client, "fastapi", "test-serper-key")

    assert asyncio.run(exercise()) == ["fastapi background"]
    assert calls == 2


def test_autosuggest_markup_is_progressive_and_preference_requires_serper(env):
    render = _fresh("render")
    enabled = render._search_form("fastapi", suggest=True)
    disabled = render._search_form("fastapi", suggest=False)
    assert 'data-suggest="1"' in enabled
    assert 'role="combobox"' in enabled
    assert 'aria-controls="query-suggestions"' in enabled
    assert 'role="listbox"' in enabled
    assert 'data-suggest=' not in disabled
    assert 'role="combobox"' not in disabled
    assert '<button type="submit" aria-label="Search">' in disabled

    no_key = render.preferences([], set(), "", "moderate", 10,
                                serper_available=False, suggest=True)
    keyed = render.preferences([], set(), "", "moderate", 10,
                               serper_available=True, suggest=True)
    assert 'name="suggest" value="1" checked' in no_key
    assert "DuckDuckGo" in no_key
    assert 'value="serper"' not in no_key
    assert 'name="suggest" value="1" checked' in keyed
    assert "Google (Serper)" in keyed


def test_suggest_route_enforces_key_preference_and_returns_json(env, monkeypatch):
    import base64
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    async def fake_ddg(cli, query):
        return ["duckduckgo suggestion"]

    monkeypatch.setattr(app_mod.suggest, "get_ddg", fake_ddg)
    app_mod.ENGINES = []
    ddg_resp = client.get("/api/suggest?q=fa", headers=headers)
    assert ddg_resp.status_code == 200
    assert ddg_resp.json()["suggestions"] == ["duckduckgo suggestion"]

    app_mod.ENGINES = [app_mod.BY_NAME["serper"]]
    app_mod.ENV = {"SERPER_API_KEY": "test-serper-key"}

    async def fake_get(client, query, api_key):
        assert query == "fastapi back"
        assert api_key == "test-serper-key"
        return ["fastapi background tasks", "fastapi backend"]

    monkeypatch.setattr(app_mod.suggest, "get", fake_get)
    client.cookies.set("tv_suggest_engine", "serper")
    good = client.get("/api/suggest?q=fastapi%20back", headers=headers)
    assert good.status_code == 200
    assert good.json()["suggestions"] == ["fastapi background tasks", "fastapi backend"]
    assert good.headers["cache-control"] == "private, max-age=60"

    client.cookies.set("tv_suggest", "0")
    assert client.get("/api/suggest?q=fastapi", headers=headers).status_code == 403


def test_preference_save_cannot_enable_suggest_without_serper(env):
    import base64
    import re
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # GET /preferences?save=1 must not mutate state (CSRF protection via POST).
    get_only = client.get("/preferences?save=1&suggest=1", headers=headers, follow_redirects=False)
    assert get_only.status_code == 200
    assert "set-cookie" not in get_only.headers
    m = re.search(r'name="csrf" value="([^"]+)"', get_only.text)
    assert m
    csrf = m.group(1)

    app_mod.ENGINES = []
    saved = client.post("/preferences",
                        data={"csrf": csrf, "suggest": "1", "suggest_engine": "serper"},
                        headers=headers, follow_redirects=False)
    assert saved.status_code == 303
    assert saved.cookies["tv_suggest"] == "1"
    assert saved.cookies["tv_suggest_engine"] == "auto"

    app_mod.ENGINES = [app_mod.BY_NAME["serper"]]
    saved = client.post("/preferences",
                        data={"csrf": csrf, "suggest": "1", "suggest_engine": "serper"},
                        headers=headers, follow_redirects=False)
    assert saved.cookies["tv_suggest"] == "1"
    assert saved.cookies["tv_suggest_engine"] == "serper"


# ------------------------------------------------------------------ quick answer
def test_answer_trigger_and_exa_cache(env):
    import asyncio
    import httpx
    answers = _fresh("answers")
    assert answers.triggered("What is Paris?")
    assert answers.triggered("What is Paris?  ")
    assert not answers.triggered("What is Paris")
    assert not answers.triggered("?")
    assert answers.question("What is Paris??") == "What is Paris"
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        assert request.headers["x-api-key"] == "exa-test"
        return httpx.Response(200, json={
            "answer": "Paris [1][2].",
            "citations": [
                {"title": "Britannica", "url": "https://britannica.com/place/Paris"},
                {"title": "Unsafe", "url": "javascript:alert(1)"},
                {"title": "Wikipedia", "url": "https://wikipedia.org/wiki/Paris"},
            ],
        })

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            first = await answers.get(client, "exa", "What is Paris?", {"EXA_API_KEY": "exa-test"})
            second = await answers.get(client, "exa", " what is paris? ", {"EXA_API_KEY": "exa-test"})
            return first, second

    first, second = asyncio.run(exercise())
    assert first.ok and first.text == "Paris [1][2]."
    assert len(first.citations) == 3
    assert sum(bool(c.url) for c in first.citations) == 2
    assert first.citations[1].url == ""          # position [2] was not shifted
    assert second.cached_age is not None and second.ms == 0
    assert calls == 1


def test_answer_failures_are_not_cached(env):
    import asyncio
    import httpx
    answers = _fresh("answers")
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, json={"error": "temporary"})
        return httpx.Response(200, json={"answer": "Paris", "citations": []})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            failed = await answers.get(client, "exa", "Capital?", {"EXA_API_KEY": "k"})
            recovered = await answers.get(client, "exa", "Capital?", {"EXA_API_KEY": "k"})
            return failed, recovered

    failed, recovered = asyncio.run(exercise())
    assert failed.error == "The answer provider is temporarily unavailable."
    assert recovered.ok and calls == 2


def test_valyu_answer_stream_collects_text_and_sources(env):
    import asyncio
    import httpx
    answers = _fresh("answers")
    payload = (
        'data: {"search_results":[{"title":"Britannica","url":"https://britannica.com/place/Paris"}]}\n\n'
        'data: {"choices":[{"delta":{"content":"Paris is the capital "}}]}\n\n'
        'data: {"choices":[{"delta":{"content":"of France ([Britannica](https://britannica.com/place/Paris))."}}]}\n\n'
        'data: {"success":true,"cost":{"total_deduction_dollars":0.01}}\n\n'
        'data: [DONE]\n\n'
    )

    def handler(request):
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=payload.encode())

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await answers.get(client, "valyu", "Capital of France?", {"VALYU_API_KEY": "k"})

    result = asyncio.run(exercise())
    assert result.ok
    assert result.text.startswith("Paris is the capital of France")
    assert result.citations[0].title == "Britannica"


def test_quick_answer_render_escapes_html_and_links_citations(env):
    answers = _fresh("answers")
    render = _fresh("render")
    result = answers.AnswerResult("exa", ms=1036, citations=[
        answers.Citation("Britannica", "https://britannica.com/place/Paris")],
        text="**Paris** [1][1] <script>alert(1)</script>\n[Britannica](https://britannica.com/place/Paris)")
    html = render._quick_answer(result, new_tab=True)
    assert "Quick answer" in html and "Exa" in html and "1.0s" in html
    assert '<span class="qcluster">' in html
    assert "<strong>Paris</strong>" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert 'aria-label="Source 1: Britannica"' in html
    assert 'target="_blank"' in html
    assert "1 source" in html


def test_answer_preference_lists_only_supported_configured_engines(env):
    providers = _fresh("providers")
    render = _fresh("render")
    choices = [providers.BY_NAME["exa"], providers.BY_NAME["tavily"]]
    html = render.preferences([], set(), "", "moderate", 10,
                              answer_engines=choices, answer=True, answer_engine="tavily")
    assert 'name="answer" value="1" checked' in html
    assert '<option value="exa">Exa</option>' in html
    assert '<option value="tavily" selected>Tavily</option>' in html
    assert '<option value="linkup"' not in html
    assert "end a query with ?" in html


def test_answer_preference_save_requires_a_supported_key(env):
    import base64
    import re
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    page = client.get("/preferences", headers=headers)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    app_mod.ENGINES = []
    saved = client.post("/preferences", data={"csrf": csrf, "answer": "1", "answer_engine": "exa"},
                        headers=headers, follow_redirects=False)
    assert saved.cookies["tv_answer"] == "0"
    assert saved.cookies["tv_answer_engine"].strip('"') == ""

    app_mod.ENGINES = [app_mod.BY_NAME["exa"], app_mod.BY_NAME["tavily"]]
    saved = client.post("/preferences", data={"csrf": csrf, "answer": "1", "answer_engine": "tavily"},
                        headers=headers, follow_redirects=False)
    assert saved.cookies["tv_answer"] == "1"
    assert saved.cookies["tv_answer_engine"] == "tavily"


def test_api_answer_runs_only_for_enabled_web_page_one_question(env, monkeypatch):
    import base64
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["exa"]]
    app_mod.ENV = {"EXA_API_KEY": "exa-test"}
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    client.cookies.set("tv_answer", "1")
    client.cookies.set("tv_answer_engine", "exa")
    calls = []

    async def fake_search(query, *args, **kwargs):
        return {"results": [], "merged": [], "ranked": [], "window": [],
                "elapsed": 0.01, "cached_age": None}

    async def fake_answer(client, engine, query, env, use_cache=True):
        calls.append((engine, query, use_cache))
        return app_mod.answers.AnswerResult("exa", "Paris [1]", [
            app_mod.answers.Citation("Britannica", "https://britannica.com/place/Paris")], ms=1000)

    monkeypatch.setattr(app_mod, "search", fake_search)
    monkeypatch.setattr(app_mod.answers, "get", fake_answer)
    # Default /api/search does not block on quick answer unless include_answer=1 / answer=1 / !quick.
    default_resp = client.get("/api/search?q=Capital%20of%20France%3F", headers=headers)
    assert default_resp.status_code == 200
    assert default_resp.json()["quick_answer"] is None
    assert calls == []

    good = client.get("/api/search?q=Capital%20of%20France%3F&include_answer=1", headers=headers)
    assert good.status_code == 200
    assert good.json()["quick_answer"]["answer"] == "Paris [1]"
    assert good.json()["quick_answer"]["citations"][0]["title"] == "Britannica"
    assert calls == [("exa", "Capital of France?", True)]

    for path in ("/api/search?q=Capital%3F&page=2&include_answer=1",
                 "/api/search?q=Capital%3F&tab=news&include_answer=1"):
        response = client.get(path, headers=headers)
        assert response.status_code == 200
        assert response.json()["quick_answer"] is None
    assert len(calls) == 1

    client.cookies.set("tv_answer", "0")
    disabled = client.get("/api/search?q=Capital%3F&include_answer=1", headers=headers)
    assert disabled.json()["quick_answer"] is None
    assert len(calls) == 1

    # Removing the chosen provider must not silently spend money with another one.
    client.cookies.set("tv_answer", "1")
    client.cookies.set("tv_answer_engine", "exa")
    app_mod.ENGINES = [app_mod.BY_NAME["tavily"]]
    removed = client.get("/api/search?q=Capital%3F&include_answer=1", headers=headers)
    assert removed.json()["quick_answer"] is None
    assert len(calls) == 1


# ------------------------------------------------------- parallel & perplexity
def test_parallel_search_v1_payload_and_response(env):
    import asyncio
    import json
    import httpx
    providers = _fresh("providers")
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["key"] = request.headers["x-api-key"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "results": [
                {
                    "title": "Parallel Docs",
                    "url": "https://docs.parallel.ai/search",
                    "publish_date": "2026-10-15",
                    "excerpts": ["Fast web search API.", "Returns ranked excerpts."],
                },
                {
                    "title": "Unsafe",
                    "url": "javascript:alert(1)",
                    "excerpts": ["ignored"],
                },
            ]
        })

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await providers.run_engine(
                client, providers.BY_NAME["parallel"], "parallel search", 30,
                {"PARALLEL_API_KEY": "par-test-key"}, 5.0,
                providers.QueryOpts(time_range="month"),
            )

    res = asyncio.run(exercise())
    assert res.ok
    assert captured["url"] == "https://api.parallel.ai/v1/search"
    assert captured["key"] == "par-test-key"
    assert captured["body"]["mode"] == "fast"
    assert captured["body"]["objective"] == "parallel search"
    assert captured["body"]["search_queries"] == ["parallel search"]
    assert captured["body"]["advanced_settings"]["max_results"] == 20
    after = captured["body"]["advanced_settings"]["source_policy"]["after_date"]
    assert len(after) == 10 and after[4] == "-" and after[7] == "-"
    assert len(res.hits) == 1
    assert res.hits[0].title == "Parallel Docs"
    assert res.hits[0].published == "2026-10-15"
    assert "Fast web search API." in res.hits[0].snippet


def test_perplexity_search_payload_and_response(env):
    import asyncio
    import json
    import httpx
    providers = _fresh("providers")
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["auth"] = request.headers["Authorization"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "results": [
                {
                    "title": "Python 3.15 Release",
                    "url": "https://www.python.org/downloads/release/python-3150/",
                    "snippet": "Python 3.15 brings new profiling tools.",
                    "date": "2026-10-05",
                    "last_updated": "2026-10-06",
                },
                {
                    "title": "Bad Scheme",
                    "url": "data:text/html,hi",
                    "snippet": "ignored",
                },
            ]
        })

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await providers.run_engine(
                client, providers.BY_NAME["perplexity"], "python 3.15", 30,
                {"PERPLEXITY_API_KEY": "pplx-test-key"}, 5.0,
                providers.QueryOpts(time_range="week"),
            )

    res = asyncio.run(exercise())
    assert res.ok
    assert captured["url"] == "https://api.perplexity.ai/search"
    assert captured["auth"] == "Bearer pplx-test-key"
    assert captured["body"] == {
        "query": "python 3.15",
        "max_results": 20,
        "search_type": "web",
        "search_recency_filter": "week",
    }
    assert len(res.hits) == 1
    assert res.hits[0].title == "Python 3.15 Release"
    assert res.hits[0].published == "2026-10-05"
    assert "profiling tools" in res.hits[0].snippet


def test_parallel_and_perplexity_specs_and_ui_registration(env):
    providers = _fresh("providers")
    answers = _fresh("answers")
    render = _fresh("render")

    par = providers.BY_NAME["parallel"]
    pplx = providers.BY_NAME["perplexity"]
    assert par.tier == "fast" and par.time_range is True
    assert pplx.tier == "fast" and pplx.time_range is True
    assert "parallel" in render.ENGINE_HUES
    assert "perplexity" in render.ENGINE_HUES

    avail = providers.available({"PARALLEL_API_KEY": "p", "PERPLEXITY_API_KEY": "x"})
    assert {s.name for s in avail} >= {"parallel", "perplexity"}
    ans_avail = [s.name for s in answers.available(avail)]
    assert "perplexity" in ans_avail and "parallel" in ans_avail

    keys_html = render.keys_page(providers.SPECS, {}, True, "csrf-token")
    assert "PARALLEL_API_KEY" in keys_html
    assert "PERPLEXITY_API_KEY" in keys_html
    assert 'type="password"' not in keys_html
    assert 'data-1p-ignore' in keys_html and 'data-bwignore' in keys_html
    assert '-webkit-text-security:disc' in keys_html


def test_perplexity_quick_answer_extracts_text_and_indexed_citations(env):
    import asyncio
    import json
    import httpx
    answers = _fresh("answers")
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["auth"] = request.headers["Authorization"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "output": [
                {
                    "type": "search_results",
                    "results": [
                        {"id": 1, "title": "Rust Blog", "url": "https://blog.rust-lang.org/release"},
                        {"id": 2, "title": "Bad", "url": "javascript:alert(1)"},
                        {"id": 3, "title": "Rust Docs", "url": "https://doc.rust-lang.org/stable/"},
                    ],
                },
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": "Rust released a new version [1][3]."},
                    ],
                },
            ]
        })

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await answers.get(client, "perplexity", "Latest Rust release?",
                                     {"PERPLEXITY_API_KEY": "pplx-k"})

    res = asyncio.run(exercise())
    assert res.ok
    assert captured["url"] == "https://api.perplexity.ai/v1/agent"
    assert captured["auth"] == "Bearer pplx-k"
    assert captured["body"]["effort"] == "fast"
    assert captured["body"]["input"] == "Latest Rust release"
    assert res.text == "Rust released a new version [1][3]."
    assert len(res.citations) == 3
    assert res.citations[0].url == "https://blog.rust-lang.org/release"
    assert res.citations[1].url == ""             # placeholder keeps [3] aligned
    assert res.citations[2].url == "https://doc.rust-lang.org/stable/"


def test_parallel_quick_answer_extracts_output_text_and_annotations(env):
    import asyncio
    import json
    import httpx
    answers = _fresh("answers")
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["auth"] = request.headers["Authorization"]
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "output_text": "Paris is the capital of France.",
            "output": [
                {
                    "type": "message",
                    "content": [
                        {
                            "type": "output_text",
                            "text": "Paris is the capital of France.",
                            "annotations": [
                                {"type": "url_citation", "title": "Britannica",
                                 "url": "https://britannica.com/place/Paris"},
                                {"type": "url_citation", "title": "Britannica dup",
                                 "url": "https://britannica.com/place/Paris"},
                                {"type": "url_citation", "title": "Unsafe",
                                 "url": "javascript:alert(1)"},
                                {"type": "url_citation", "text": "Wikipedia",
                                 "url": "https://wikipedia.org/wiki/Paris"},
                            ],
                        }
                    ],
                }
            ],
        })

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await answers.get(client, "parallel", "Capital of France?",
                                     {"PARALLEL_API_KEY": "par-k"})

    res = asyncio.run(exercise())
    assert res.ok
    assert captured["url"] == "https://api.parallel.ai/v1/responses"
    assert captured["auth"] == "Bearer par-k"
    assert captured["body"]["model"] == "parallel"
    assert captured["body"]["reasoning"] == {"effort": "low"}
    assert res.text == "Paris is the capital of France."
    assert [c.url for c in res.citations if c.url] == [
        "https://britannica.com/place/Paris",
        "https://wikipedia.org/wiki/Paris",
    ]
    assert [c.title for c in res.citations if c.url] == ["Britannica", "Wikipedia"]


def test_canonical_url_strips_search_highlight_and_wrapper_params(env):
    merge_mod = _fresh("merge")
    base = "https://docs.python.org/3/library/asyncio-task.html"
    assert merge_mod.canonical_url(base + "?highlight=create_task") == base
    assert merge_mod.canonical_url("https://postgresql.org/docs/current/sql-vacuum.html?trk=abc") == (
        "https://postgresql.org/docs/current/sql-vacuum.html")
    assert merge_mod.canonical_url("https://kernel.org/?wpappninja_v=x&wpmobileexternal=true") == (
        "https://kernel.org/")
    assert merge_mod.canonical_url("https://healthline.com/a?utm=") == "https://healthline.com/a"
    assert merge_mod.canonical_url("https://superuser.com/q/1?noredirect=1") == "https://superuser.com/q/1"
    assert merge_mod.canonical_url("https://itsfoss.com/p?__mp_fmt=md") == "https://itsfoss.com/p"
    assert merge_mod.canonical_url("https://example.com/p?__cf_chl_rt_tk=abc") == "https://example.com/p"
    assert merge_mod.canonical_url("https://example.com/p?%3A~%3Atext=hello") == "https://example.com/p"
    # Meaningful query parameters must survive untouched.
    assert merge_mod.canonical_url("https://youtube.com/watch?v=abc123") == "https://youtube.com/watch?v=abc123"


def test_clean_strips_markdown_tables_but_keeps_title_pipes(env):
    providers = _fresh("providers")
    assert providers._clean("FastAPI | Docs") == "FastAPI | Docs"
    cleaned = providers._clean("Release |State|current| |--|--| |Name|F44| |Version|44|")
    assert "--" not in cleaned
    assert "|" not in cleaned
    assert "State current Name F44 Version 44" in cleaned


def test_ranking_engine_weights_scale_rrf_and_preserve_consensus(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")
    brave_one = merge_mod.MergedHit(
        title="Python Guide", url="https://a.example/guide",
        snippet="Complete Python guide for writing clean code.",
        engines=["brave"], score=1 / 61, best_rank=1,
        sources=[{"e": "brave", "r": 1}],
    )
    keenable_one = merge_mod.MergedHit(
        title="Python Guide", url="https://b.example/guide",
        snippet="Complete Python guide for writing clean code.",
        engines=["keenable"], score=1 / 61, best_rank=1,
        sources=[{"e": "keenable", "r": 1}],
    )
    two_engine = merge_mod.MergedHit(
        title="Python Guide", url="https://c.example/guide",
        snippet="Complete Python guide for writing clean code.",
        engines=["keenable", "perplexity"], score=2 / 61, best_rank=1,
        sources=[{"e": "keenable", "r": 1}, {"e": "perplexity", "r": 1}],
    )
    ordered = ranking.rank([keenable_one, brave_one, two_engine], "python guide")
    assert [r.hit.url for r in ordered] == [two_engine.url, brave_one.url, keenable_one.url]


def test_tech_staleness_applies_to_choice_not_evergreen_troubleshooting(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")
    old_qa = merge_mod.MergedHit(
        title="Add Windows BitLocker boot entry to GRUB",
        url="https://superuser.com/questions/1829683/grub-bitlocker",
        snippet="Detailed steps to configure a GRUB boot menu entry for Windows encrypted with BitLocker.",
        engines=["brave", "serper"], score=2 / 61, best_rank=1,
        published="2023-01-10",
        sources=[{"e": "brave", "r": 1}, {"e": "serper", "r": 1}],
    )
    ranked_troubleshoot = ranking.rank([old_qa], "grub boots into windows bitlocker")
    assert ranked_troubleshoot[0].features.penalties == 0.0

    old_review = merge_mod.MergedHit(
        title="Best Android Browsers Tested",
        url="https://example.org/best-android-browsers",
        snippet="We tested the top Android browsers for speed and privacy.",
        engines=["brave"], score=1 / 61, best_rank=1,
        published="2023-01-10",
        sources=[{"e": "brave", "r": 1}],
    )
    ranked_choice = ranking.rank([old_review], "best android browser")
    assert ranked_choice[0].features.penalties >= ranking.DEFAULT_CONFIG["penalties"]["tech_stale_3y"]


def test_community_threads_exempt_from_seo_listicle_and_silent_e_stemming(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")

    reddit = merge_mod.MergedHit(
        title="Best VPN for Android?",
        url="https://reddit.com/r/androidapps/comments/1/best_vpn_for_android",
        snippet="Looking for recommendations on the best VPN for Android.",
        engines=["brave"], score=1 / 61, best_rank=1,
        sources=[{"e": "brave", "r": 1}],
    )
    farm = merge_mod.MergedHit(
        title="Top 10 Best VPN for Android 2026 Reviewed",
        url="https://randomvpnblog.example/blog/best-vpn-for-android-2026",
        snippet="We may earn affiliate commission on our expert tested picks.",
        engines=["brave"], score=1 / 61, best_rank=1,
        sources=[{"e": "brave", "r": 1}],
    )
    ranked = {r.hit.url: r for r in ranking.rank([reddit, farm], "best vpn for android")}
    assert ranked[reddit.url].features.seo == 0.0
    assert ranked[farm.url].features.seo > 0.3

    # Silent-e stemming matches 'grading' <-> 'grade' and 'taking' <-> 'take', while
    # short tokens remain strict.
    assert ranking._coverage(["grading"], "How To Grade Vinyl Records") == 1.0
    assert ranking._coverage(["taking"], "Best Note Take Apps") == 1.0
    assert ranking._coverage(["ai"], "He said the main domain") == 0.0


def test_path_warez_heuristic_does_not_poison_host_cache(env):
    import asyncio
    rep = _fresh("reputation")
    svc = rep.ReputationService()

    first = asyncio.run(svc.check_many(["https://sharedhost.example/crack-download/tool"]))
    assert first["sharedhost.example"].category == "suspicious"
    assert svc._cached("sharedhost.example") is None

    second = asyncio.run(svc.check_many(["https://sharedhost.example/docs/getting-started"]))
    assert second["sharedhost.example"].category != "suspicious"


def test_opensearch_suggestions_format_and_scoped_token(env, monkeypatch):
    import base64
    import xml.etree.ElementTree as ET

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # Unauthenticated /opensearch.xml is public for browser discovery, WITHOUT leaking suggest token.
    anon_xml = client.get("/opensearch.xml")
    assert anon_xml.status_code == 200
    assert "application/x-suggestions+json" in anon_xml.text
    assert "token=" not in anon_xml.text

    # Authenticated /opensearch.xml includes the scoped suggest token.
    app_mod.ENGINES = [app_mod.BY_NAME["serper"]]
    app_mod.ENV = {"SERPER_API_KEY": "test-serper-key"}
    xml_resp = client.get("/opensearch.xml", headers=headers)
    assert xml_resp.status_code == 200
    assert xml_resp.headers["content-type"].startswith("application/opensearchdescription+xml")
    root = ET.fromstring(xml_resp.text)
    urls = {el.attrib["type"]: el.attrib["template"]
            for el in root.findall("{http://a9.com/-/spec/opensearch/1.1/}Url")}
    assert "text/html" in urls
    assert "application/x-suggestions+json" in urls
    suggest_tmpl = urls["application/x-suggestions+json"]
    assert "format=opensearch" in suggest_tmpl
    assert "token=" in suggest_tmpl

    token = app_mod.auth.suggest_token()
    assert token

    async def fake_ddg(cli, query):
        assert query == "fastapi back"
        return ["fastapi background tasks", "fastapi backend"]

    monkeypatch.setattr(app_mod.suggest, "get_ddg", fake_ddg)

    # Unauthenticated or bad token fails with 401; valid token works for /api/suggest only.
    assert client.get("/api/suggest?q=fastapi%20back&format=opensearch").status_code == 401
    assert client.get("/api/suggest?q=fastapi%20back&format=opensearch&token=bad").status_code == 401
    assert client.get(f"/api/search?q=fastapi&token={token}").status_code == 401

    tok_resp = client.get(f"/api/suggest?q=fastapi%20back&format=opensearch&token={token}")
    assert tok_resp.status_code == 200
    assert tok_resp.headers["content-type"].startswith("application/x-suggestions+json")
    assert tok_resp.json() == ["fastapi back", ["fastapi background tasks", "fastapi backend"]]

    # Short / bang queries still return OpenSearch tuple shape.
    short_resp = client.get(f"/api/suggest?q=f&format=opensearch&token={token}")
    assert short_resp.status_code == 200
    assert short_resp.headers["content-type"].startswith("application/x-suggestions+json")
    assert short_resp.json() == ["f", []]

    # Epoch bump revokes older suggest tokens.
    env.setenv("TRIVET_SESSION_EPOCH", "1")
    assert client.get(f"/api/suggest?q=fastapi%20back&format=opensearch&token={token}").status_code == 401

    # Preferences page surfaces the ready-to-paste setup URLs.
    prefs = client.get("/preferences", headers=headers)
    assert prefs.status_code == 200
    assert "format=opensearch" in prefs.text
    assert "/search?q=%s" in prefs.text


# -------------------------------------------- personal domain rules & capsules
def test_domain_rules_normalization_matching_and_import_export(env):
    doms = _fresh("domains")

    assert doms.normalize_domain("https://www.Example.COM/foo/bar?x=1") == "example.com"
    assert doms.normalize_domain("*://*.pinterest.com/*") == "pinterest.com"
    assert doms.normalize_domain("*.sub.site.org") == "sub.site.org"
    assert doms.normalize_domain("/regex-pattern/") == ""
    assert doms.normalize_domain("javascript:alert(1)") == ""
    assert doms.normalize_domain("localhost") == ""

    doms.set_rule("example.com", "block", "spam host")
    doms.set_rule("docs.example.com", "pin", "official docs")
    doms.set_rule("goodblog.org", "raise")
    doms.set_rule("noisy.net", "lower")

    rmap = doms.rules_map()
    # Exact subdomain rule overrides parent rule; sibling inherits parent rule.
    assert doms.match_rule("docs.example.com", rmap) == ("docs.example.com", "pin")
    assert doms.match_rule("shop.example.com", rmap) == ("example.com", "block")
    assert doms.match_rule("www.goodblog.org", rmap) == ("goodblog.org", "raise")
    assert doms.match_rule("other.io", rmap) is None

    # uBlacklist export includes only blocked domains.
    ub = doms.export_ublacklist()
    assert "*://*.example.com/*" in ub
    assert "goodblog.org" not in ub

    # Round-trip JSON export and uBlacklist bulk import.
    exported = doms.export_json()
    doms.set_rule("example.com", "clear")
    assert "example.com" not in doms.rules_map()

    added, skipped = doms.import_text(exported)
    assert added == 4 and skipped == 0
    assert doms.rules_map()["example.com"] == "block"

    added2, skipped2 = doms.import_text(
        "# comment\n*://*.contentfarm.io/*\n/regex-skip/\nbadhost\nsite2.net\n",
        default_action="block",
    )
    assert added2 == 2 and skipped2 == 2
    assert doms.rules_map()["contentfarm.io"] == "block"
    assert doms.rules_map()["site2.net"] == "block"


def test_domain_rules_affect_web_ranking_and_block_filtering(env):
    ranking = _fresh("ranking")
    from merge import MergedHit

    def mk(url, title, rank=2):
        return MergedHit(
            title=title, url=url,
            snippet="Detailed guide about linux containers and networking setup for home servers.",
            engines=["brave", "serper"], score=0.032, best_rank=rank,
            sources=[{"e": "brave", "r": rank, "s": None}, {"e": "serper", "r": rank, "s": None}],
        )

    hits = [
        mk("https://blocked.example/containers", "Linux Containers Guide", rank=1),
        mk("https://lowered.example/containers", "Linux Containers Guide", rank=1),
        mk("https://neutral.example/containers", "Linux Containers Guide", rank=2),
        mk("https://raised.example/containers", "Linux Containers Guide", rank=3),
        mk("https://pinned.example/containers", "Linux Containers Guide", rank=4),
    ]
    rules = {
        "blocked.example": "block",
        "lowered.example": "lower",
        "raised.example": "raise",
        "pinned.example": "pin",
    }
    ranked = ranking.rank(hits, "linux containers guide", user_rules=rules)
    hosts = [r.hit.domain for r in ranked]
    assert "blocked.example" not in hosts
    assert hosts == ["pinned.example", "raised.example", "neutral.example", "lowered.example"]
    assert ranked[0].features.user_rule == "pin"
    assert ranked[0].features.user_delta > 0
    assert ranked[-1].features.user_rule == "lower"
    assert ranked[-1].features.user_delta < 0


def test_capsules_indie_web_discussions_docs_academic_and_custom(env, tmp_path, monkeypatch):
    sw = _fresh("smallweb")
    sw_file = tmp_path / "smallweb.txt"
    sw_file.write_text("https://coolperson.blog/feed.xml\nhttps://www.reddit.com/r/x.rss\n")
    monkeypatch.setattr(sw, "PATH", str(sw_file))
    sw._dataset.invalidate()

    caps = _fresh("capsules")
    ranking = _fresh("ranking")
    from merge import MergedHit

    # Built-in Indie Web capsule matches smallweb + indie platforms and excludes big corporate hosts.
    indie = caps.get("indie")
    assert indie is not None and indie.name == "Indie Web"
    assert caps.matches_hit(indie, "coolperson.blog", "https://coolperson.blog/posts/dns")
    assert caps.matches_hit(indie, "alice.bearblog.dev", "https://alice.bearblog.dev/notes")
    assert caps.matches_hit(indie, "example.org", "https://example.org/~jdoe/guide.html")
    assert not caps.matches_hit(indie, "reddit.com", "https://reddit.com/r/linux")
    assert not caps.matches_hit(indie, "forbes.com", "https://forbes.com/best-browsers")

    # Discussions includes GitHub issues and Reddit, excludes GitHub repo root.
    disc = caps.get("discussions")
    assert caps.matches_hit(disc, "github.com", "https://github.com/org/repo/issues/42")
    assert caps.matches_hit(disc, "reddit.com", "https://www.reddit.com/r/selfhosted/comments/1")
    assert not caps.matches_hit(disc, "github.com", "https://github.com/org/repo")

    # Docs & Code includes GitHub repo root and docs.*, excludes GitHub issues.
    docs = caps.get("docs")
    assert caps.matches_hit(docs, "github.com", "https://github.com/org/repo")
    assert caps.matches_hit(docs, "docs.caddyserver.com", "https://docs.caddyserver.com/install")
    assert not caps.matches_hit(docs, "github.com", "https://github.com/org/repo/issues/42")

    # Academic keeps Wikipedia un-demoted even on choice queries.
    acad = caps.get("academic")
    assert caps.matches_hit(acad, "arxiv.org", "https://arxiv.org/abs/2501.00001")
    assert caps.matches_hit(acad, "cs.stanford.edu", "https://cs.stanford.edu/paper")
    wiki_hit = MergedHit(
        title="Comparison of web browsers - Wikipedia",
        url="https://en.wikipedia.org/wiki/Comparison_of_web_browsers",
        snippet="Comprehensive comparison of modern web browsers and engines.",
        engines=["brave"], score=0.016, best_rank=1,
        sources=[{"e": "brave", "r": 1, "s": None}],
    )
    normal_wiki = ranking.rank([wiki_hit], "best web browsers")[0]
    acad_wiki = ranking.rank([wiki_hit], "best web browsers", capsule=acad)[0]
    assert acad_wiki.score > normal_wiki.score

    # Custom capsule CRUD, reserved slug guard, and domain filtering.
    with pytest.raises(ValueError):
        caps.save_custom(name="Indie", slug="indie", include_raw="example.com")

    custom = caps.save_custom(
        name="Linux Homelab",
        description="Linux distros and self-hosting",
        include_raw="archlinux.org\nfedoramagazine.org\n.edu",
        exclude_raw="medium.com",
        keywords="linux",
        time_range="year",
    )
    assert custom.slug == "linux-homelab"
    assert caps.get("linux-homelab") is not None
    assert caps.matches_hit(custom, "wiki.archlinux.org", "https://wiki.archlinux.org/title/Podman")
    assert caps.matches_hit(custom, "mit.edu", "https://mit.edu/linux")
    assert not caps.matches_hit(custom, "medium.com", "https://medium.com/linux")
    assert not caps.matches_hit(custom, "randomblog.com", "https://randomblog.com/linux")
    assert custom.effective_query("podman quadlet") == "podman quadlet linux"

    # Built-in toggle and custom deletion.
    assert caps.set_enabled("academic", False)
    assert all(c.slug != "academic" for c in caps.list_all(include_disabled=False))
    assert caps.set_enabled("academic", True)
    assert caps.delete_custom("linux-homelab")
    assert caps.get("linux-homelab") is None


def test_provider_domain_scoping_and_cache_key_capsule_isolation(env):
    import asyncio
    import json
    import httpx

    providers = _fresh("providers")
    cache = _fresh("cache")

    base_k = cache.make_key("podman", ["brave"], "any", "moderate", 10, "auto", "web", "")
    cap_k = cache.make_key("podman", ["brave"], "any", "moderate", 10, "auto", "web", "indie-sig")
    assert base_k != cap_k

    captured: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "api.exa.ai":
            captured["exa"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if host == "api.parallel.ai":
            captured["parallel"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if host == "api.perplexity.ai":
            captured["perplexity"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if host == "google.serper.dev":
            captured["serper"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"organic": []})
        raise AssertionError(f"Unexpected host: {host}")

    opts = providers.QueryOpts(
        include_domains=("reddit.com", "lobste.rs"),
        exclude_domains=("pinterest.com",),
    )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await providers.exa(client, "systemd timer", 5, "k", opts)
            await providers.parallel(client, "systemd timer", 5, "k", opts)
            await providers.perplexity(client, "systemd timer", 5, "k", opts)
            await providers.serper(client, "systemd timer", 5, "k", opts)

    asyncio.run(run())
    assert captured["exa"]["includeDomains"] == ["reddit.com", "lobste.rs"]
    assert captured["exa"]["excludeDomains"] == ["pinterest.com"]
    assert captured["parallel"]["advanced_settings"]["source_policy"]["include_domains"] == ["reddit.com", "lobste.rs"]
    assert captured["parallel"]["advanced_settings"]["source_policy"]["exclude_domains"] == ["pinterest.com"]
    assert captured["perplexity"]["search_domain_filter"] == ["reddit.com", "lobste.rs"]
    assert "(site:reddit.com OR site:lobste.rs)" in captured["serper"]["q"]


def test_domains_and_capsules_routes_csrf_and_immediate_cache_effect(env, monkeypatch):

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "test-brave-key"}
    client = _SyncASGIClient(app_mod.app)

    # Sign in to get a real session cookie (required for session-bound CSRF).
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    assert login.status_code == 303
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    assert sess_cookie
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)

    import hmac
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    # Forged CSRF is rejected on /domains/action, /settings/domains, and /settings/capsules.
    bad_act = client.post(
        "/domains/action",
        data={"csrf": "wrong", "domain": "spam.example", "action": "block", "next": "/search?q=test"},
        follow_redirects=False,
    )
    assert bad_act.status_code == 303 and "error=" in bad_act.headers["location"]
    assert app_mod.domains.count() == 0

    # Off-site next URL on /domains/action is clamped to "/".
    ok_act = client.post(
        "/domains/action",
        data={"csrf": csrf, "domain": "spam.example", "action": "block", "next": "https://evil.example/pwn"},
        follow_redirects=False,
    )
    assert ok_act.status_code == 303
    assert ok_act.headers["location"] == "/"
    assert app_mod.domains.rules_map()["spam.example"] == "block"

    # Settings pages render cleanly and escape user input.
    create_cap = client.post(
        "/settings/capsules",
        data={
            "csrf": csrf, "action": "save",
            "name": "My <script>Capsule</script>",
            "slug": "my-cap",
            "description": "Custom <b>desc</b>",
            "include_domains": "good.example\nspam.example",
        },
        follow_redirects=False,
    )
    assert create_cap.status_code == 303 and "saved=" in create_cap.headers["location"]

    caps_page = client.get("/settings/capsules")
    assert caps_page.status_code == 200
    assert "Indie Web" in caps_page.text
    assert "<script>Capsule</script>" not in caps_page.text
    assert "&lt;script&gt;Capsule&lt;/script&gt;" in caps_page.text

    # Stub engine fetch: verify cache hit still honors newly added domain block immediately.
    from providers import Hit
    calls = 0

    async def fake_run_engine(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        nonlocal calls
        calls += 1
        return app_mod.EngineResult(
            name=spec.name, ok=True, ms=42,
            hits=[
                Hit(title="Good Site", url="https://good.example/a",
                    snippet="Helpful article about python testing.", engine=spec.name, rank=1),
                Hit(title="Blocked Site", url="https://spam.example/b",
                    snippet="Spammy article about python testing.", engine=spec.name, rank=2),
                Hit(title="Outside Capsule", url="https://other.example/c",
                    snippet="Another article about python testing.", engine=spec.name, rank=3),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)

    # Inside custom capsule: other.example filtered by capsule, spam.example hidden by block rule.
    r1 = client.get("/search?q=python+testing&capsule=my-cap")
    assert r1.status_code == 200
    assert "Good Site" in r1.text
    assert "Blocked Site" not in r1.text
    assert "Outside Capsule" not in r1.text
    assert "1 blocked" in r1.text
    assert "Indie Web" in r1.text
    assert calls == 1

    # Unblocking spam.example takes effect on the cached search without re-calling upstream engines.
    client.post(
        "/domains/action",
        data={"csrf": csrf, "domain": "spam.example", "action": "clear", "next": "/search?q=python+testing&capsule=my-cap"},
        follow_redirects=False,
    )
    r2 = client.get("/search?q=python+testing&capsule=my-cap")
    assert r2.status_code == 200
    assert "Blocked Site" in r2.text
    assert calls == 1

    # /settings/domains page and /debug/rank with capsule both render cleanly.
    dom_page = client.get("/settings/domains")
    assert dom_page.status_code == 200
    assert "Personal domains" in dom_page.text

    dbg = client.get("/debug/rank?q=python+testing&capsule=my-cap")
    assert dbg.status_code == 200
    assert "capsule:" in dbg.text

    # /api/search includes capsule metadata & blocked_count; /healthz reports counts.
    api_r = client.get("/api/search?q=python+testing&capsule=my-cap")
    assert api_r.status_code == 200
    body = api_r.json()
    assert body["capsule"]["slug"] == "my-cap"
    assert body["blocked_count"] == 0
    assert len(body["results"]) == 2

    hz = client.get("/healthz").json()
    assert hz["capsules"]["custom"] == 1
    assert hz["capsules"]["builtin"] == 4
    assert hz["domain_rules"] == 0

    # Export endpoints work cleanly.
    exp = client.get("/settings/domains/export?fmt=json")
    assert exp.status_code == 200
    assert exp.json()["version"] == 1
    exp_ub = client.get("/settings/domains/export?fmt=ublacklist")
    assert exp_ub.status_code == 200

    # Filter bar renders Capsule, Time, and Engines dropdowns and accepts repeated engines params.
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["serper"]]
    app_mod.ENV = {"BRAVE_API_KEY": "k1", "SERPER_API_KEY": "k2"}
    r3 = client.get("/search?q=python+testing&engines=brave&engines=serper&time=week")
    assert r3.status_code == 200
    assert '<summary><span class="fdd-lbl">Capsule</span> <span class="fdd-val">All web</span>' in r3.text
    assert '<summary><span class="fdd-lbl">Time</span> <span class="fdd-val">Past week</span>' in r3.text
    assert '<summary><span class="fdd-lbl">Engines</span> <span class="fdd-val">All (2)</span>' in r3.text
    assert 'class="fdd-form"' in r3.text


# --------------------------------------------------- zero-cost instant widgets
def test_instant_widgets_evaluators_and_safety(env):
    from datetime import datetime, timezone

    inst = _fresh("instant")
    fixed_now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    # Calculator & percentages
    assert inst.evaluate("145 * 1.08").headline == "156.6"
    assert inst.evaluate("2^10").headline == "1,024"
    assert inst.evaluate("sqrt(144)").headline == "12"
    assert inst.evaluate("15% of 240").headline == "36"
    off = inst.evaluate("20% off 80")
    assert off.headline == "64" and ("Savings", "16") in off.rows

    # Non-false-positives & DoS/injection safety
    for non_match in (
        "2026-12-01", "3.14.1", "404", "self-hosted", "peer-to-peer",
        "best self hosted rss reader", "9**9**9", "factorial(9999)",
        "__import__('os').system('id')", "!w 2+2",
    ):
        assert inst.evaluate(non_match, now=fixed_now) is None, non_match

    # Unit conversions
    temp = inst.evaluate("250 C to F")
    assert temp.headline == "482 °F"
    assert inst.evaluate("320 px to rem").headline == "20 rem"
    assert inst.evaluate("8 b to B").headline == "1 B"
    assert inst.evaluate("1 GiB to MiB").headline == "1,024 MiB"
    assert inst.evaluate("5 kg to km") is None

    # World clock & timezone conversion
    tokyo = inst.evaluate("time in tokyo", now=fixed_now)
    assert tokyo.kind == "timezone" and "21:00" in tokyo.headline
    conv = inst.evaluate("14:30 UTC to tokyo", now=fixed_now)
    assert conv.kind == "timezone" and "23:30" in conv.headline

    # Unix epoch (seconds, ms, ISO date, now)
    ep = inst.evaluate("unix 1732990000", now=fixed_now)
    assert ep.kind == "epoch" and "2024-11-30" in ep.headline
    ep_ms = inst.evaluate("epoch 1732990000000", now=fixed_now)
    assert ep_ms.headline == ep.headline
    ep_d = inst.evaluate("unix 2026-12-01", now=fixed_now)
    assert ep_d.headline == str(int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()))
    assert inst.evaluate("unix now", now=fixed_now).headline == str(int(fixed_now.timestamp()))

    # Color + WCAG contrast
    col = inst.evaluate("#1a4fd6")
    assert col.kind == "color" and col.swatch == "#1a4fd6"
    assert any(k == "Contrast vs white" and "AA" in v for k, v in col.rows)
    assert inst.evaluate("rgb(26, 79, 214)").swatch == "#1a4fd6"
    assert inst.evaluate("rgb(300, 0, 0)") is None

    # CIDR / subnet
    cidr = inst.evaluate("192.168.1.0/24")
    assert cidr.kind == "cidr" and cidr.headline == "192.168.1.0/24"
    assert ("Broadcast", "192.168.1.255") in cidr.rows
    assert any(k == "Hosts" and "254 usable" in v for k, v in cidr.rows)
    assert inst.evaluate("2001:db8::/32").kind == "cidr"

    # HTTP status
    st = inst.evaluate("http 429")
    assert st.kind == "http" and "429" in st.headline
    assert inst.evaluate("http 999") is None

    # Cron explainer
    cr = inst.evaluate("*/15 * * * *", now=fixed_now)
    assert cr.kind == "cron" and "Every 15 minutes" in cr.headline
    assert any(k == "Next runs" and "12:15 UTC" in v for k, v in cr.rows)
    cr2 = inst.evaluate("cron 0 9 * * 1-5", now=fixed_now)
    assert "Monday through Friday" in cr2.headline

    # Base, encodings, hashes, UUID
    assert inst.evaluate("0xff to dec").headline == "255"
    assert inst.evaluate("hex 255").headline == "0xff"
    assert inst.evaluate("base64 encode hello").headline == "aGVsbG8="
    assert inst.evaluate("base64 decode aGVsbG8=").headline == "hello"
    assert inst.evaluate("url encode a b&c").headline == "a%20b%26c"
    assert len(inst.evaluate("sha256 hello").headline) == 64
    assert len(inst.evaluate("uuid").headline) == 36


def test_instant_widget_short_circuits_engines_and_respects_web_override(env, monkeypatch):
    import base64
    from providers import Hit

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "test-brave-key"}
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    calls = 0

    async def fake_run_engine(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        nonlocal calls
        calls += 1
        return app_mod.EngineResult(
            name=spec.name, ok=True, ms=30,
            hits=[Hit(title="Temperature conversion guide", url="https://example.com/temp",
                      snippet="How to convert Celsius to Fahrenheit.", engine=spec.name, rank=1)],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run_engine)

    # Default search short-circuits paid engines (0 API calls) and offers ?web=1 fallback.
    r1 = client.get("/search?q=250+C+to+F", headers=headers)
    assert r1.status_code == 200
    assert calls == 0
    assert "482 °F" in r1.text
    assert "Search web engines anyway" in r1.text
    assert "web=1" in r1.text

    # /api/search also short-circuits and returns structured instant payload.
    api1 = client.get("/api/search?q=250+C+to+F", headers=headers)
    assert api1.status_code == 200
    assert calls == 0
    j1 = api1.json()
    assert j1["instant"]["headline"] == "482 °F"
    assert j1["engines"] == []

    # ?web=1 runs upstream engines AND still shows the instant widget above results.
    r2 = client.get("/search?q=250+C+to+F&web=1", headers=headers)
    assert r2.status_code == 200
    assert calls == 1
    assert "482 °F" in r2.text
    assert "Temperature conversion guide" in r2.text
    assert "Search web engines anyway" not in r2.text

    # Swatch CSS injection is refused by render._instant_card.
    bad = app_mod.instant.InstantAnswer("color", "Color", "#000", swatch="red;background:url(x)")
    html = app_mod.render._instant_card(bad)
    assert "style=" not in html


# -------------------------------------------- normalized search operators (opt 2)
def test_query_parser_operators_and_local_enforcement(env):
    from datetime import datetime, timezone
    from merge import MergedHit

    qp = _fresh("query_parser")
    ranking = _fresh("ranking")

    p = qp.parse('podman "quadlet unit" site:docs.podman.io -site:medium.com after:2025 before:2026-06')
    assert p.has_operators
    assert p.clean_query == 'podman "quadlet unit"'
    assert p.include_domains == ("docs.podman.io",)
    assert p.exclude_domains == ("medium.com",)
    assert p.exact_phrases == ("quadlet unit",)
    assert p.after == "2025-01-01"
    assert p.before == "2026-06-30"

    # Quoted operators are treated as literal phrases, not operators.
    quoted = qp.parse('"site:example.com" after:bad-date')
    assert not quoted.include_domains
    assert quoted.exact_phrases == ("site:example.com",)
    assert quoted.after == ""

    fixed_now = datetime(2026, 7, 1, tzinfo=timezone.utc)
    # Matching hit passes; excluded host, missing exact phrase, or out-of-range date are dropped.
    assert qp.matches_hit(p, "docs.podman.io", "https://docs.podman.io/quadlet",
                          "Podman Quadlet Unit Guide", "Using systemd.", "2025-05-10", now=fixed_now)
    assert not qp.matches_hit(p, "medium.com", "https://medium.com/quadlet",
                              "Podman Quadlet Unit Guide", "Using systemd.", "2025-05-10", now=fixed_now)
    assert not qp.matches_hit(p, "docs.podman.io", "https://docs.podman.io/other",
                              "Podman Containers", "No phrase here.", "2025-05-10", now=fixed_now)
    assert not qp.matches_hit(p, "docs.podman.io", "https://docs.podman.io/old",
                              "Podman Quadlet Unit Guide", "Old release.", "2023-01-15", now=fixed_now)
    # Undated page is kept rather than falsely penalized for missing metadata.
    assert qp.matches_hit(p, "docs.podman.io", "https://docs.podman.io/undated",
                          "Podman Quadlet Unit Guide", "Undated doc.", None, now=fixed_now)

    hits = [
        MergedHit(title="Podman Quadlet Unit Guide", url="https://docs.podman.io/a",
                  snippet="Systemd quadlet unit reference.", engines=["brave"], score=0.016,
                  best_rank=1, sources=[{"e": "brave", "r": 1, "s": None}]),
        MergedHit(title="Podman Quadlet Unit on Medium", url="https://medium.com/b",
                  snippet="Systemd quadlet unit blog.", engines=["brave"], score=0.020,
                  best_rank=1, sources=[{"e": "brave", "r": 1, "s": None}]),
        MergedHit(title="Podman Basics", url="https://docs.podman.io/c",
                  snippet="Containers without phrase.", engines=["brave"], score=0.020,
                  best_rank=1, sources=[{"e": "brave", "r": 1, "s": None}]),
    ]
    ranked = ranking.rank(hits, p.raw, parsed_query=p)
    assert [r.hit.url for r in ranked] == ["https://docs.podman.io/a"]


def test_operators_passed_to_providers_and_api_response(env, monkeypatch):
    import asyncio
    import base64
    import json
    import httpx
    from providers import Hit

    providers = _fresh("providers")
    captured: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.exa.ai":
            captured["exa"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if request.url.host == "google.serper.dev":
            captured["serper"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"organic": []})
        raise AssertionError(request.url)

    opts = providers.QueryOpts(
        include_domains=("archlinux.org",),
        exclude_domains=("pinterest.com",),
        after_date="2025-01-01",
        before_date="2026-06-30",
    )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            await providers.exa(c, "systemd", 5, "k", opts)
            await providers.serper(c, "systemd", 5, "k", opts)

    asyncio.run(run())
    assert captured["exa"]["startPublishedDate"] == "2025-01-01T00:00:00Z"
    assert captured["exa"]["endPublishedDate"] == "2026-06-30T23:59:59Z"
    assert captured["exa"]["includeDomains"] == ["archlinux.org"]
    assert captured["exa"]["excludeDomains"] == ["pinterest.com"]
    assert "site:archlinux.org" in captured["serper"]["q"]
    assert "-site:pinterest.com" in captured["serper"]["q"]
    assert "after:2025-01-01" in captured["serper"]["q"]

    # End-to-end /search & /api/search surface active operators and enforce them locally.
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "k"}
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    async def fake_run(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        assert opts.exclude_domains == ("spam.example",)
        return app_mod.EngineResult(
            name=spec.name, ok=True, ms=25,
            hits=[
                Hit(title="Keep Me", url="https://good.example/1",
                    snippet="Exact phrase match here.", engine=spec.name, rank=1),
                Hit(title="Drop Excluded", url="https://spam.example/2",
                    snippet="Exact phrase match here.", engine=spec.name, rank=2),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    r = client.get('/search?q="exact+phrase"+-site:spam.example', headers=headers)
    assert r.status_code == 200
    assert "Keep Me" in r.text and "Drop Excluded" not in r.text
    assert 'class="opchip"' in r.text

    api_r = client.get('/api/search?q="exact+phrase"+-site:spam.example', headers=headers)
    assert api_r.status_code == 200
    body = api_r.json()
    assert body["operators"]["exclude_domains"] == ["spam.example"]
    assert body["operators"]["exact_phrases"] == ["exact phrase"]
    assert len(body["results"]) == 1


# ------------------------------------ custom bangs, bang & fallback suggest (opt 6)
def test_custom_bangs_override_builtin_and_local_bang_search(env, tmp_path, monkeypatch):
    import json
    b = _fresh("bangs")
    bfile = tmp_path / "bangs.json"
    bfile.write_text(json.dumps([
        {"t": "w", "s": "Wikipedia", "d": "en.wikipedia.org",
         "u": "https://en.wikipedia.org/w/index.php?search={{{s}}}"},
        {"t": "gh", "s": "GitHub", "d": "github.com",
         "u": "https://github.com/search?q={{{s}}}"},
        {"t": "hn", "s": "Hacker News", "d": "news.ycombinator.com",
         "u": "https://hn.algolia.com/?q={{{s}}}"},
    ]))
    monkeypatch.setattr(b, "PATH", str(bfile))
    b._dataset.invalidate()

    # Custom bang supports %s placeholder and overrides built-in !hn.
    saved = b.save_custom("!hn", "My HN Mirror", "https://hn.local/search?q=%s")
    assert saved["trigger"] == "hn"
    assert "{{{s}}}" in saved["template"]
    b.save_custom("notes", "Personal Notes", "https://notes.local/?q={{{s}}}")

    resolved = b.resolve("!hn rust")
    assert resolved["url"] == "https://hn.local/search?q=rust"
    assert resolved["custom"] is True

    # Invalid scheme rejected.
    with pytest.raises(ValueError):
        b.save_custom("bad", "Bad", "javascript:alert(1)")

    # Local bang autocomplete puts custom bangs first and matches built-ins with $0 cost.
    matches = b.search("!n")
    assert matches[0]["trigger"] == "notes" and matches[0]["custom"] is True
    matches_g = b.search("!g")
    assert any(m["trigger"] == "gh" and m["name"] == "GitHub" for m in matches_g)
    # Stops suggesting once a space follows the trigger.
    assert b.search("!gh rust") == []

    assert b.delete_custom("hn")
    assert b.resolve("!hn rust")["url"] == "https://hn.algolia.com/?q=rust"


def test_brave_autosuggest_local_history_fallback_and_bang_routes(env, monkeypatch):
    import asyncio
    import base64
    import hmac
    import httpx

    suggest = _fresh("suggest")

    def brave_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Subscription-Token"] == "test-brave-key"
        return httpx.Response(200, json={"results": [
            {"query": "fedora silverblue"},
            {"query": "fedora atomic"},
        ]})

    async def ex_brave():
        async with httpx.AsyncClient(transport=httpx.MockTransport(brave_handler)) as c:
            return await suggest.get_brave(c, "fedora", "test-brave-key")

    assert asyncio.run(ex_brave()) == ["fedora silverblue", "fedora atomic"]

    # Seed local SQLite query cache for local history fallback.
    cache_mod = _fresh("cache")
    cache_mod.put("k1", "podman quadlet systemd", {"v": 4, "merged": [], "engines": []})
    assert "podman quadlet systemd" in suggest.local_history("podman qu")

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    # Brave alone enables live suggestions without Serper.
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "test-brave-key"}
    client = _SyncASGIClient(app_mod.app)

    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess)
    csrf = hmac.new(sess.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    async def fail_brave(cli, q, key):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(app_mod.suggest, "get_brave", fail_brave)
    client.cookies.set("tv_suggest_engine", "brave")
    # When Brave fails, /api/suggest degrades gracefully to local cached query history.
    fb = client.get("/api/suggest?q=podman+qu")
    assert fb.status_code == 200
    assert "podman quadlet systemd" in fb.json()["suggestions"]

    # Custom bangs CRUD route + CSRF check + /api/bangs autocomplete route.
    bad_csrf = client.post("/settings/bangs", data={"csrf": "bad", "trigger": "x", "name": "X", "template": "https://x.test/?q=%s"}, follow_redirects=False)
    assert bad_csrf.status_code == 303 and "error=" in bad_csrf.headers["location"]

    ok_save = client.post("/settings/bangs", data={"csrf": csrf, "trigger": "ok", "name": "OpenKnowledge", "template": "https://ok.local/?q=%s"}, follow_redirects=False)
    assert ok_save.status_code == 303 and "saved=" in ok_save.headers["location"]

    page = client.get("/settings/bangs")
    assert page.status_code == 200 and "!ok" in page.text and "OpenKnowledge" in page.text

    ab = client.get("/api/bangs?q=!o")
    assert ab.status_code == 200
    assert ab.json()["bangs"][0]["trigger"] == "ok"


def test_indie_web_capsule_upstream_steering_and_tiered_ranking(env, tmp_path, monkeypatch):
    import asyncio
    import json
    import httpx
    from merge import MergedHit

    sw = _fresh("smallweb")
    sw_file = tmp_path / "smallweb.txt"
    sw_file.write_text("https://verified-author.blog/rss.xml\n")
    monkeypatch.setattr(sw, "PATH", str(sw_file))
    sw._dataset.invalidate()

    caps = _fresh("capsules")
    providers = _fresh("providers")
    ranking = _fresh("ranking")
    indie = caps.get("indie")

    # Upstream steering sends personal-site category to Exa, indie objective to Parallel,
    # and blog + -site exclusions to Serper.
    captured: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.exa.ai":
            captured["exa"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if request.url.host == "api.parallel.ai":
            captured["parallel"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"results": []})
        if request.url.host == "google.serper.dev":
            captured["serper"] = json.loads(request.content.decode())
            return httpx.Response(200, json={"organic": []})
        raise AssertionError(request.url)

    opts = providers.QueryOpts(
        exclude_domains=indie.effective_provider_exclude(),
        indie_web=True,
    )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            await providers.exa(c, "mastodon", 10, "k", opts)
            await providers.parallel(c, "mastodon", 10, "k", opts)
            await providers.serper(c, "mastodon", 10, "k", opts)

    asyncio.run(run())
    assert captured["exa"]["category"] == "personal site"
    assert "wikipedia.org" in captured["exa"]["excludeDomains"]
    assert "personal blog" in captured["parallel"]["objective"].lower()
    assert "(blog OR essay OR notes)" in captured["serper"]["q"]
    assert "-site:wikipedia.org" in captured["serper"]["q"]

    # Local filtering excludes corporate/social giants, keeps independent sites,
    # and ranks verified Indie Web directory sites above general independent sites.
    def mk(url, title):
        return MergedHit(
            title=title, url=url,
            snippet="Notes on running a self-hosted Mastodon instance on a small VPS.",
            engines=["brave"], score=0.016, best_rank=2,
            sources=[{"e": "brave", "r": 2, "s": None}],
        )

    hits = [
        mk("https://en.wikipedia.org/wiki/Mastodon", "Mastodon - Wikipedia"),
        mk("https://techcrunch.com/mastodon-review", "Mastodon Review"),
        mk("https://independent-site.org/about", "Mastodon Notes"),
        mk("https://verified-author.blog/mastodon", "Mastodon Notes"),
    ]
    ranked = ranking.rank(hits, "mastodon", capsule=indie)
    hosts = [r.hit.domain for r in ranked]
    assert "en.wikipedia.org" not in hosts
    assert "techcrunch.com" not in hosts
    assert hosts == ["verified-author.blog", "independent-site.org"]


# ------------------------------------ non-blocking & on-demand quick answers (opt 3)
def test_quick_answer_sqlite_persistence_and_non_blocking_ondemand_flow(env, monkeypatch):
    import asyncio
    import base64
    import httpx
    from providers import Hit

    ans = _fresh("answers")
    ans.clear_cache()
    upstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={
            "answer": "Paris is the capital [1] <script>x</script>.",
            "citations": [{"title": "Britannica", "url": "https://britannica.com/place/Paris"}],
        })

    async def call_once():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await ans.get(c, "exa", "Capital of France?", {"EXA_API_KEY": "k"})

    first = asyncio.run(call_once())
    assert first.ok and upstream_calls == 1

    # Simulate service restart by clearing in-memory cache; SQLite still serves the hit.
    ans._CACHE.clear()
    peeked = ans.peek_cached("exa", "capital of france?")
    assert peeked is not None and peeked.ok and peeked.cached_age is not None
    second = asyncio.run(call_once())
    assert second.ok and second.cached_age is not None and upstream_calls == 1

    # Route tests: non-blocking ? search, /api/answer, cached inline render, and on-demand button.
    ans.clear_cache()
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["exa"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk", "EXA_API_KEY": "ek"}
    client = _SyncASGIClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    client.cookies.set("tv_answer", "1")
    client.cookies.set("tv_answer_engine", "exa")

    search_calls = 0
    answer_calls = 0

    async def fake_run(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        nonlocal search_calls
        search_calls += 1
        return app_mod.EngineResult(
            name=spec.name, ok=True, ms=20,
            hits=[Hit(title="France Info", url="https://example.com/france",
                      snippet="Capital of France overview.", engine=spec.name, rank=1)],
        )

    async def fake_answer(cli, engine, query, env_d, use_cache=True):
        nonlocal answer_calls
        if use_cache:
            hit = app_mod.answers.peek_cached(engine, query)
            if hit is not None:
                return hit
        answer_calls += 1
        res = app_mod.answers.AnswerResult(
            engine, "Paris [1] <script>bad</script>",
            [app_mod.answers.Citation("Britannica", "https://britannica.com/place/Paris")],
            ms=950,
        )
        app_mod.answers._db_put(engine, app_mod.answers.question(query), res, __import__("time").time())
        return res

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    monkeypatch.setattr(app_mod.answers, "get", fake_answer)

    # 1. Uncached '?' search renders web results immediately without blocking on answers.get.
    r_pending = client.get("/search?q=Capital+of+France%3F&engines=brave", headers=headers)
    assert r_pending.status_code == 200
    assert "France Info" in r_pending.text
    assert 'id="qa-slot"' in r_pending.text
    assert 'class="quick qpending qloading"' in r_pending.text
    assert 'data-answer-url="/api/answer?' in r_pending.text
    assert "answer=1" in r_pending.text
    assert search_calls == 1 and answer_calls == 0

    # 2. /api/answer fetches the answer, returns sanitized HTML, and caches in SQLite.
    api_ans = client.get("/api/answer?q=Capital+of+France%3F&engine=exa", headers=headers)
    assert api_ans.status_code == 200
    payload = api_ans.json()
    assert payload["ok"] is True and answer_calls == 1
    assert "Paris" in payload["html"]
    assert "<script>bad</script>" not in payload["html"]
    assert "&lt;script&gt;bad&lt;/script&gt;" in payload["html"]

    # 3. Unconfigured explicit engine on /api/answer is refused with 403.
    bad_eng = client.get("/api/answer?q=Capital%3F&engine=tavily", headers=headers)
    assert bad_eng.status_code == 403

    # 4. Repeat '?' search serves the cached answer inline (no pending placeholder).
    r_cached = client.get("/search?q=Capital+of+France%3F&engines=brave", headers=headers)
    assert r_cached.status_code == 200
    assert 'class="quick qpending qloading"' not in r_cached.text
    assert '<aside class="quick" ' in r_cached.text
    assert "Paris" in r_cached.text
    assert search_calls == 1 and answer_calls == 1

    # 5. Non-'?' search shows the on-demand Quick answer button; clicking ?answer=1 reuses cached web results.
    r_plain = client.get("/search?q=podman+quadlet&engines=brave", headers=headers)
    assert r_plain.status_code == 200
    assert 'class="qa-btn"' in r_plain.text
    assert search_calls == 2 and answer_calls == 1

    r_ondemand = client.get("/search?q=podman+quadlet&engines=brave&answer=1", headers=headers)
    assert r_ondemand.status_code == 200
    assert "Paris" in r_ondemand.text
    assert 'class="qa-btn"' not in r_ondemand.text
    assert search_calls == 2 and answer_calls == 2


# ------------------------------------ option 5: cost/quota, circuit breaker, key test
def test_cost_quota_stats_circuit_breaker_and_key_probe(env, monkeypatch):
    import asyncio
    import hmac
    import httpx

    monkeypatch.setenv("TRIVET_QUOTAS", '{"brave": 500, "valyu": 100}')
    st = _fresh("stats")
    prov = _fresh("providers")
    prov.breaker_reset()

    # Record search + non-search telemetry; skipped and cooldown rows must be ignored.
    st.record([
        prov.EngineResult("brave", ok=True, ms=120),
        prov.EngineResult("valyu", ok=True, ms=900, cost_usd=0.0125),
        prov.EngineResult("exa", ok=True, skipped=True, ms=0),
        prov.EngineResult("serper", ok=False, ms=0, error="cooldown (15m left · HTTP 429)"),
    ], kind="web")
    st.record_call("brave", 45, True, kind="suggest")
    st.record_call("exa", 620, True, kind="answer")

    m = st.monthly_summary()
    by_eng = {r["engine"]: r for r in m["engines"]}
    assert m["total_calls"] == 4
    assert by_eng["brave"]["calls"] == 2
    assert by_eng["brave"]["by_kind"]["web"] == 1
    assert by_eng["brave"]["by_kind"]["suggest"] == 1
    assert by_eng["brave"]["quota"] == 500
    assert by_eng["valyu"]["reported_cost"] is True
    assert by_eng["valyu"]["est_cost_usd"] == 0.0125
    assert by_eng["valyu"]["quota"] == 100
    assert "serper" not in by_eng
    assert by_eng["exa"]["by_kind"]["answer"] == 1

    # Circuit breaker: HTTP 401 trips 30m cooldown immediately; 3x 429 trips 15m cooldown.
    upstream_hits = 0

    async def fake_fn_401(client, query, limit, key, opts):
        nonlocal upstream_hits
        upstream_hits += 1
        req = httpx.Request("GET", "https://api.example.test")
        resp = httpx.Response(401, request=req)
        raise httpx.HTTPStatusError("unauth", request=req, response=resp)

    spec_401 = prov.Spec("test401", "Test401", ("TEST401_KEY",), fake_fn_401, "fast", "test")

    async def run_401():
        async with httpx.AsyncClient() as cli:
            r1 = await prov.run_engine(cli, spec_401, "q", 5, {"TEST401_KEY": "k"}, 5.0, prov.QueryOpts())
            r2 = await prov.run_engine(cli, spec_401, "q", 5, {"TEST401_KEY": "k"}, 5.0, prov.QueryOpts())
            return r1, r2

    r1, r2 = asyncio.run(run_401())
    assert not r1.ok and r1.error == "HTTP 401"
    assert not r2.ok and r2.error.startswith("cooldown (")
    assert upstream_hits == 1
    assert prov.breaker_status("test401") is not None

    burst_hits = 0
    succeed_now = False

    async def fake_fn_429(client, query, limit, key, opts):
        nonlocal burst_hits
        burst_hits += 1
        if succeed_now:
            return [prov.Hit("OK", "https://ok.example", "ok", "test429", 1)], None
        req = httpx.Request("GET", "https://api.example.test")
        resp = httpx.Response(429, request=req)
        raise httpx.HTTPStatusError("rate", request=req, response=resp)

    spec_429 = prov.Spec("test429", "Test429", ("TEST429_KEY",), fake_fn_429, "fast", "test")

    async def run_429():
        nonlocal succeed_now
        async with httpx.AsyncClient() as cli:
            for _ in range(3):
                r = await prov.run_engine(cli, spec_429, "q", 5, {"TEST429_KEY": "k"}, 5.0, prov.QueryOpts())
                assert r.error == "HTTP 429"
            # 4th call short-circuits without hitting upstream
            r4 = await prov.run_engine(cli, spec_429, "q", 5, {"TEST429_KEY": "k"}, 5.0, prov.QueryOpts())
            assert r4.error.startswith("cooldown (")
            # bypass_breaker probes upstream and clears breaker on success
            succeed_now = True
            r5 = await prov.run_engine(cli, spec_429, "q", 5, {"TEST429_KEY": "k"}, 5.0,
                                       prov.QueryOpts(), bypass_breaker=True)
            return r5

    r5 = asyncio.run(run_429())
    assert r5.ok and burst_hits == 4 and prov.breaker_status("test429") is None
    prov.breaker_reset()

    # Route tests: /stats monthly spend + breaker banner, and /settings/keys Test action.
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk"}
    app_mod.providers._breaker_record_fail("brave", "HTTP 401", status_code=401)
    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    st_resp = client.get("/stats")
    assert st_resp.status_code == 200
    assert "Monthly usage" in st_resp.text
    assert "Circuit breaker active" in st_resp.text
    assert "/stats/feedback" in st_resp.text

    async def fake_probe(cli, spec, query, limit, env_d, timeout, opts, mode="web", bypass_breaker=False):
        assert bypass_breaker is True
        app_mod.providers.breaker_reset(spec.name)
        return app_mod.EngineResult(spec.name, ok=True, ms=55,
                                    hits=[prov.Hit("T", "https://t.example", "s", spec.name, 1)])

    monkeypatch.setattr(app_mod, "run_engine", fake_probe)
    test_post = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "test"},
        follow_redirects=False,
    )
    assert test_post.status_code == 303
    assert "tested=" in test_post.headers["location"]
    assert "OK" in test_post.headers["location"]
    assert app_mod.providers.breaker_status("brave") is None

    keys_resp = client.get("/settings/keys")
    assert keys_resp.status_code == 200
    assert 'value="test"' in keys_resp.text
    assert "% ok" in keys_resp.text


# ----------------------------------- option 8: feedback UI, affinity, eval bookmarks
def test_feedback_dashboard_affinity_and_eval_bookmarks(env, monkeypatch):
    import hmac

    fb = _fresh("feedback")
    rk = _fresh("ranking")
    mg = _fresh("merge")

    # Seed impressions and clicks across two domains + a zero-click query.
    h_fav = mg.MergedHit(title="Fav Docs", url="https://fav.example/guide",
                         snippet="python guide", engines=["brave"], best_rank=1, score=0.5)
    h_other = mg.MergedHit(title="Other Docs", url="https://other.example/guide",
                           snippet="python guide", engines=["brave"], best_rank=1, score=0.5)
    r_fav = rk.Ranked(hit=h_fav, score=0.5, features=rk.Features())
    r_other = rk.Ranked(hit=h_other, score=0.5, features=rk.Features())

    for i in range(6):
        iid = f"imp{i:04d}"
        fb.log_impression(iid, "python guide", "v1", ["brave"], [r_other, r_fav])
        fb.log_click(iid, 2, h_fav.url)
    fb.log_impression("impzero", "obscure zero click query", "v1", ["brave"], [r_other])

    zc = fb.zero_click_queries()
    assert any(r["query"] == "obscure zero click query" for r in zc)

    aff = fb.domain_affinity()
    assert aff["fav.example"] > 0
    assert aff["other.example"] < 0

    # Opt-in affinity shifts ranking when passed, leaves it untouched when omitted.
    m1 = mg.MergedHit(title="Other Docs", url="https://other.example/guide",
                      snippet="python guide", engines=["brave"], best_rank=1, score=0.5)
    m2 = mg.MergedHit(title="Fav Docs", url="https://fav.example/guide",
                      snippet="python guide", engines=["brave"], best_rank=1, score=0.5)
    plain = rk.rank([m1, m2], "python guide")
    boosted = rk.rank([m1, m2], "python guide", domain_affinity=aff)
    assert plain[0].features.affinity == 0.0
    assert boosted[0].hit.domain == "fav.example"
    assert boosted[0].features.affinity == aff["fav.example"]

    # Route tests: /stats/feedback, POST /debug/eval (CSRF + save + delete), GET /debug/eval/export.
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk"}
    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    # Forged CSRF rejected
    bad_ev = client.post("/debug/eval", data={"csrf": "bad", "query": "foo", "expected": "foo.com"},
                         follow_redirects=False)
    assert bad_ev.status_code == 303 and "error=" in bad_ev.headers["location"]
    assert fb.list_eval_queries() == []

    # Valid save + export + dashboard rendering + delete
    ok_ev = client.post("/debug/eval", data={
        "csrf": csrf, "action": "save", "query": "python guide",
        "expected": "fav.example/guide\npython.org", "notes": "fav should be top",
        "next": "/stats/feedback",
    }, follow_redirects=False)
    assert ok_ev.status_code == 303 and "saved=" in ok_ev.headers["location"]

    exp = client.get("/debug/eval/export")
    assert exp.status_code == 200
    exp_data = exp.json()
    assert len(exp_data) == 1
    assert exp_data[0]["query"] == "python guide"
    assert exp_data[0]["expected"] == ["fav.example/guide", "python.org"]

    fb_page = client.get("/stats/feedback")
    assert fb_page.status_code == 200
    assert "Click feedback" in fb_page.text
    assert "fav.example" in fb_page.text
    assert "obscure zero click query" in fb_page.text
    assert "/debug/eval/export" in fb_page.text

    del_ev = client.post("/debug/eval", data={
        "csrf": csrf, "action": "delete", "query": "python guide", "next": "/stats/feedback",
    }, follow_redirects=False)
    assert del_ev.status_code == 303
    assert fb.list_eval_queries() == []

    # next path with existing query string appends &error= / &saved= instead of a second ?
    bad_qs = client.post("/debug/eval", data={
        "csrf": "bad", "query": "foo", "expected": "foo.com", "next": "/stats/feedback?hours=168",
    }, follow_redirects=False)
    assert bad_qs.status_code == 303
    assert bad_qs.headers["location"].startswith("/stats/feedback?hours=168&error=")
    assert bad_qs.headers["location"].count("?") == 1

    ok_qs = client.post("/debug/eval", data={
        "csrf": csrf, "action": "save", "query": "qs test", "expected": "example.com",
        "next": "/stats/feedback?hours=168",
    }, follow_redirects=False)
    assert ok_qs.status_code == 303
    assert ok_qs.headers["location"].startswith("/stats/feedback?hours=168&saved=")
    assert ok_qs.headers["location"].count("?") == 1

    del_qs = client.post("/debug/eval", data={
        "csrf": csrf, "action": "delete", "query": "qs test", "next": "/stats/feedback?hours=168",
    }, follow_redirects=False)
    assert del_qs.status_code == 303
    assert del_qs.headers["location"].startswith("/stats/feedback?hours=168&saved=")
    assert del_qs.headers["location"].count("?") == 1
    assert fb.list_eval_queries() == []


# ----------- option 9: snippet highlight, wayback, image size/lightbox, synced prefs
def test_reading_polish_highlight_wayback_images_and_synced_prefs(env, monkeypatch):

    rd = _fresh("render")
    ps = _fresh("prefs_store")

    # 1. Server-side snippet highlighting escapes HTML and ignores operators/stopwords.
    hl = rd._highlight_snippet(
        "Use <script>alert(1)</script> FastAPI middleware with Python and async routes.",
        'site:fastapi.tiangolo.com "fastapi middleware" and python',
    )
    assert "<script>" not in hl and "&lt;script&gt;" in hl
    assert '<mark class="hl">FastAPI</mark>' in hl
    assert '<mark class="hl">middleware</mark>' in hl
    assert '<mark class="hl">Python</mark>' in hl
    assert '<mark class="hl">and</mark>' not in hl
    assert '<mark class="hl">site</mark>' not in hl

    # 2. Wayback Machine link appears in result menu.
    menu = rd._domain_menu("example.com", "", "csrf1", "/search?q=test",
                           page_url="https://example.com/post?a=1")
    assert "https://web.archive.org/web/*/https://example.com/post?a=1" in menu
    assert "Wayback Machine" in menu

    # 3. Image size filter + lightbox dialog + pagination URL preservation.
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk"}
    from providers import Hit

    async def fake_img_run(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        return app_mod.EngineResult(
            name=spec.name, ok=True, ms=25,
            hits=[
                Hit(title="Wide Photo", url="https://img.example/wide", snippet="",
                    engine=spec.name, rank=1, image_url="https://img.example/w.jpg",
                    thumb_url="https://img.example/wt.jpg", width=1920, height=1080),
                Hit(title="Portrait Photo", url="https://img.example/tall", snippet="",
                    engine=spec.name, rank=2, image_url="https://img.example/p.jpg",
                    thumb_url="https://img.example/pt.jpg", width=800, height=1200),
                Hit(title="Tiny Icon", url="https://img.example/icon", snippet="",
                    engine=spec.name, rank=3, image_url="https://img.example/i.jpg",
                    thumb_url="https://img.example/it.jpg", width=128, height=128),
            ],
        )

    monkeypatch.setattr(app_mod, "run_engine", fake_img_run)

    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess)

    r_wide = client.get("/search?q=mountains&tab=images&size=wide")
    assert r_wide.status_code == 200
    assert "Wide Photo" in r_wide.text
    assert "Portrait Photo" not in r_wide.text
    assert "Tiny Icon" not in r_wide.text
    assert '<dialog id="ipreview" class="ipreview" aria-labelledby="ipreview-title">' in r_wide.text
    assert '<span id="ipreview-title" class="iptitle"></span>' in r_wide.text
    assert '<button type="button" class="ithumb" aria-haspopup="dialog"' in r_wide.text
    assert '<button type="button" class="ititle" aria-haspopup="dialog">Wide Photo</button>' in r_wide.text
    assert '<a class="ithumb"' not in r_wide.text
    assert '<a class="ititle"' not in r_wide.text
    assert '<a class="ifull"' in r_wide.text
    assert "dlg.setAttribute('aria-label','Image preview')" in rd.APP_JS
    assert "lastTrigger=trigger;" in rd.APP_JS
    assert "lastTrigger&&lastTrigger.isConnected&&lastTrigger.focus" in rd.APP_JS
    assert '<summary><span class="fdd-lbl">Size</span> <span class="fdd-val">Wide</span>' in r_wide.text
    assert "size=wide" in r_wide.text

    r_port = client.get("/search?q=mountains&tab=images&size=portrait")
    assert r_port.status_code == 200
    assert "Portrait Photo" in r_port.text
    assert "Wide Photo" not in r_port.text

    # 4. Synced SQLite preferences: saved on client A (POST + CSRF), inherited by fresh cookie-less client B,
    #    and converged on returning browsers via SQLite-first timestamp cookie reconciliation.
    import hmac
    import sqlite3
    csrf = hmac.new(sess.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]
    save_r = client.post("/preferences",
                         data={"csrf": csrf, "engines": "brave", "theme": "dark", "per": "20", "affinity": "1"},
                         follow_redirects=False)
    assert save_r.status_code == 303
    saved, saved_ts = ps.load_with_timestamp(user="admin")
    assert saved["theme"] == "dark" and saved["per"] == "20" and saved["affinity"] == "1"
    assert saved_ts is not None
    assert save_r.cookies.get("tv_prefs_ts") == repr(saved_ts)

    # Fresh cookie-less client B inherits all synced SQLite preferences.
    client_b = _SyncASGIClient(app_mod.app)
    client_b.cookies.set(app_mod.auth.COOKIE_NAME, sess)
    prefs_b = client_b.get("/preferences")
    assert prefs_b.status_code == 200
    assert 'data-theme="dark"' in prefs_b.text
    assert 'value="20" selected' in prefs_b.text
    assert 'name="affinity" value="1" checked' in prefs_b.text

    # Stale local cookie without tv_prefs_ts is superseded by SQLite and refreshed on response.
    client_b.cookies.set("tv_theme", "light")
    prefs_b2 = client_b.get("/preferences")
    assert prefs_b2.status_code == 200
    assert 'data-theme="dark"' in prefs_b2.text
    assert prefs_b2.cookies.get("tv_theme") == "dark"
    assert prefs_b2.cookies.get("tv_prefs_ts") == repr(saved_ts)

    # Subsequent request from client B has matching tv_prefs_ts so no repeated cookie refresh occurs.
    prefs_b3 = client_b.get("/preferences")
    assert prefs_b3.status_code == 200
    assert 'data-theme="dark"' in prefs_b3.text
    assert "set-cookie" not in prefs_b3.headers

    # Device B saves newer preferences; returning Device A (with older tv_* and tv_prefs_ts) converges automatically.
    save_b = client_b.post("/preferences",
                           data={"csrf": csrf, "engines": "brave", "theme": "light", "per": "30", "affinity": ""},
                           follow_redirects=False)
    assert save_b.status_code == 303
    _, saved_ts_b = ps.load_with_timestamp(user="admin")
    assert saved_ts_b is not None and saved_ts_b > saved_ts
    assert save_b.cookies.get("tv_prefs_ts") == repr(saved_ts_b)

    prefs_a = client.get("/preferences")
    assert prefs_a.status_code == 200
    assert 'data-theme="light"' in prefs_a.text
    assert 'value="30" selected' in prefs_a.text
    assert 'name="affinity" value="1" checked' not in prefs_a.text
    assert prefs_a.cookies.get("tv_theme") == "light"
    assert prefs_a.cookies.get("tv_per") == "30"
    assert prefs_a.cookies.get("tv_prefs_ts") == repr(saved_ts_b)

    # Subsequent request from Device A does not trigger repeated reconciliation.
    prefs_a2 = client.get("/preferences")
    assert prefs_a2.status_code == 200
    assert 'data-theme="light"' in prefs_a2.text
    assert "set-cookie" not in prefs_a2.headers

    # Fallback to tv_* and legacy ms_* cookies when SQLite is empty or encounters sqlite3.Error.
    def _empty_load(user: str = "default"):
        return {}, None

    monkeypatch.setattr(app_mod.prefs_store, "load_with_timestamp", _empty_load)
    client_fallback = _SyncASGIClient(app_mod.app)
    client_fallback.cookies.set(app_mod.auth.COOKIE_NAME, sess)
    client_fallback.cookies.set("tv_theme", "dark")
    client_fallback.cookies.set("ms_per", "20")
    prefs_fb = client_fallback.get("/preferences")
    assert prefs_fb.status_code == 200
    assert 'data-theme="dark"' in prefs_fb.text
    assert 'value="20" selected' in prefs_fb.text

    def _broken_load(user: str = "default"):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(app_mod.prefs_store, "load_with_timestamp", _broken_load)
    prefs_err = client_fallback.get("/preferences")
    assert prefs_err.status_code == 200
    assert 'data-theme="dark"' in prefs_err.text
    assert 'value="20" selected' in prefs_err.text


# ------------------------------------------- code & UX review regression suite
def test_security_fixes_dotenv_basic_throttling_keys_csrf_and_thumb_magic(env, tmp_path):
    import base64
    import re

    # 1. load_dotenv_into_environ populates unset TRIVET_* vars without overriding existing ones.
    prov = _fresh("providers")
    env_file = tmp_path / "trivet.env"
    env_file.write_text('export TRIVET_TEST_DOTENV="from-file"\nTRIVET_USER=overridden\n')
    env.delenv("TRIVET_TEST_DOTENV", raising=False)
    prov.load_dotenv_into_environ([str(env_file)])
    assert os.environ["TRIVET_TEST_DOTENV"] == "from-file"
    assert os.environ["TRIVET_USER"] == "admin"      # existing env var wins

    # 2. thumb_proxy rejects BOM-prefixed SVG and arbitrary non-raster bytes even with image/png header.
    tp = _fresh("thumb_proxy")
    assert tp.detect_raster_type("image/png", b"\xef\xbb\xbf<svg></svg>") is None
    assert tp.detect_raster_type("image/png", b"not actually a png at all") is None

    # 3. merge handles malformed ports, preserves ?s=, strips user@/:port, and avoids single-engine inflation.
    mg = _fresh("merge")
    assert mg.canonical_url("https://example.com:99999/a") == "https://example.com:99999/a"
    assert mg.canonical_url("https://blog.example/?s=linux") == "https://blog.example/?s=linux"
    assert mg.MergedHit(title="T", url="https://user@spam.example:8443/p").domain == "spam.example"
    dup_res = prov.EngineResult("brave", ok=True, hits=[
        prov.Hit("A", "https://example.com/p", "s", "brave", 1),
        prov.Hit("A", "https://www.example.com/p?utm_source=x", "s", "brave", 3),
    ])
    merged = mg.merge([dup_res])
    assert len(merged) == 1
    assert len(merged[0].sources) == 1
    assert merged[0].score == pytest.approx(1.0 / 61.0)

    # 4. Basic Auth brute-force throttling triggers 429 after MAX_FAILURES.
    app_mod = _fresh("app")
    app_mod.auth._failures.clear()
    client = _SyncASGIClient(app_mod.app)
    bad_hdr = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
    for _ in range(app_mod.auth.MAX_FAILURES):
        assert client.get("/api/search?q=test", headers=bad_hdr).status_code == 401
    assert client.get("/api/search?q=test", headers=bad_hdr).status_code == 429
    app_mod.auth._failures.clear()

    # 5. /settings/keys works on unauthenticated loopback using _form_csrf.
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    local_app = _fresh("app")
    local_client = _SyncASGIClient(local_app.app)
    kpage = local_client.get("/settings/keys")
    assert kpage.status_code == 200
    assert "Log out" not in kpage.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', kpage.text).group(1)
    assert csrf
    saved = local_client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "save", "value": "brv-1234567890"},
        follow_redirects=False,
    )
    assert saved.status_code == 303 and "saved=BRAVE_API_KEY" in saved.headers["location"]


def test_pipeline_fixes_capsules_operators_bangs_ublacklist_and_instant(env, tmp_path, monkeypatch):
    import json
    from datetime import datetime, timezone

    # 1. Built-in capsules no longer starve their own include_domains via 8-domain allowlists.
    caps = _fresh("capsules")
    for slug in ("docs", "discussions", "academic"):
        assert caps.get(slug).effective_provider_include() == ()
    assert caps.matches_hit(caps.get("docs"), "docs.rs", "https://docs.rs/tokio")
    assert not caps.matches_hit(caps.get("docs"), "reference.com", "https://reference.com/article")
    assert not caps.is_indie_hit("substack.com", "https://substack.com/")[0]
    assert caps.is_indie_hit("alice.substack.com", "https://alice.substack.com/p/hello")[0]

    # 2. Negative terms (-word, -"phrase") and exact-phrase cache signatures + site:path.
    qp = _fresh("query_parser")
    rk = _fresh("ranking")
    ch = _fresh("cache")
    p = qp.parse('rust -game -"survival game" site:reddit.com/r/rust')
    assert p.exclude_terms == ("game", "survival game")
    assert "game" not in p.clean_query
    assert "game" not in rk.query_terms('rust -game -"survival game"')
    assert qp.matches_hit(p, "reddit.com", "https://reddit.com/r/rust/comments/1", "Rust Async", "Tokio runtime")
    assert not qp.matches_hit(p, "reddit.com", "https://reddit.com/r/linux/comments/1", "Rust Async", "Tokio")
    assert not qp.matches_hit(p, "reddit.com", "https://reddit.com/r/rust/comments/1", "Rust Game", "Base building")
    p_plain = qp.parse("podman quadlet")
    p_exact = qp.parse('"podman quadlet"')
    assert ch.make_key(p_plain.clean_query, ["brave"], "any", "moderate", 10, "auto", "web", p_plain.cache_signature()) != (
        ch.make_key(p_exact.clean_query, ["brave"], "any", "moderate", 10, "auto", "web", p_exact.cache_signature())
    )

    # 3. Bangs only match leading/trailing tokens & support Kagi relative /search?q= templates.
    bg = _fresh("bangs")
    bfile = tmp_path / "bangs.json"
    bfile.write_text(json.dumps([
        {"t": "x", "s": "X", "d": "x.com", "u": "https://x.com/search?q={{{s}}}"},
        {"t": "cpp", "s": "cppreference", "d": "kagi.com", "ad": "cppreference.com",
         "u": "/search?q={{{s}}}+site:cppreference.com"},
    ]))
    monkeypatch.setattr(bg, "PATH", str(bfile))
    bg._dataset.invalidate()
    assert bg.resolve("if !x in bash") is None
    cpp = bg.resolve("!cpp std::vector")
    assert cpp is not None and cpp["url"].startswith("/search?q=")

    # 4. uBlacklist bulk import rejects path-scoped and multi-tenant wildcard rules.
    doms = _fresh("domains")
    added, skipped = doms.import_text(
        "*://github.com/spammer/*\n*://*.github.io/spam/*\n*://*.badsite.example/*\n"
    )
    assert added == 1 and skipped == 2
    assert "badsite.example" in doms.rules_map()
    assert "github.com" not in doms.rules_map()
    assert "github.io" not in doms.rules_map()

    # 5. Instant widgets: no 500 crash on /foo time, no false positives, accurate round/pt/Tb/cron.
    inst = _fresh("instant")
    fixed_now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    for bad_q in ("/foo time", "time in /UTC", "unix", "epoch", "Phi-3", "Pi-5",
                  "9/11", "24/7", "2025-2026", "2026-12", "800-555-1234",
                  "Oct 31", "Oct 2026", "5 days in US"):
        assert inst.evaluate(bad_q, now=fixed_now) is None, bad_q
    assert inst.evaluate("sha256 python", now=fixed_now).skip_engines is False
    assert inst.evaluate("round(3.14159, 2)").headline == "3.14"
    assert inst.evaluate("2 pt to cups").headline == "4 cups"
    assert inst.evaluate("1 Tb to Gb").headline == "1,000 Gb"
    assert inst.evaluate("cron 0 9 * * mon-sun", now=fixed_now) is not None

    # 6. Quality & reputation false-positive fixes.
    qual = _fresh("quality")
    assert qual.seo_penalty("Arch Desktop", "https://example.org/docs/desktop-environment/", "", 0.35).listicle == 0.0
    rep = _fresh("reputation")
    svc = rep.ReputationService()
    assert svc._path_heuristic("man7.org", "https://man7.org/linux/man-pages/man1/ssh-keygen.1.html") is None


def test_concurrency_suggest_isolation_and_ui_tokens(env, monkeypatch):
    import asyncio
    import time

    # 1. _respect_interval serializes concurrent callers without racing stale `last`.
    prov = _fresh("providers")
    prov._THROTTLE.clear()

    async def two_calls():
        t0 = time.monotonic()
        await asyncio.gather(
            prov._respect_interval("race_test", 0.08),
            prov._respect_interval("race_test", 0.08),
        )
        return time.monotonic() - t0

    assert asyncio.run(two_calls()) >= 0.075

    # 2. Explicit suggest_engine=brave does NOT silently fall back to Serper on Brave failure.
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["serper"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk", "SERPER_API_KEY": "sk"}
    serper_called = False

    async def fail_brave(cli, q, key):
        raise app_mod.httpx.ConnectError("down")

    async def boom_serper(cli, q, key):
        nonlocal serper_called
        serper_called = True
        return ["leaked to google"]

    monkeypatch.setattr(app_mod.suggest, "get_brave", fail_brave)
    monkeypatch.setattr(app_mod.suggest, "get", boom_serper)
    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    client.cookies.set(app_mod.auth.COOKIE_NAME, login.cookies.get(app_mod.auth.COOKIE_NAME))
    client.cookies.set("tv_suggest_engine", "brave")
    resp = client.get("/api/suggest?q=private+query")
    assert resp.status_code == 200
    assert serper_called is False

    # 3. CSS defines --card / --accent-fg / --warn; conditional Log out; rank_debug theme; web=1 preserved.
    rd = _fresh("render")
    assert "--card:" in rd.CSS and "--accent-fg:" in rd.CSS and "--warn:" in rd.CSS
    no_auth_html = rd.results_page(
        q="test", hits=[], page=1, per=10, total_unique=0, elapsed=0.1,
        results=[], engines_on={"brave"}, all_engines=[prov.BY_NAME["brave"]],
        time_range="any", ss="moderate", web_override=True, auth_enabled=False,
    )
    assert "Log out" not in no_auth_html
    assert "web=1" in no_auth_html
    with_auth_html = rd.results_page(
        q="test", hits=[], page=1, per=10, total_unique=0, elapsed=0.1,
        results=[], engines_on={"brave"}, all_engines=[prov.BY_NAME["brave"]],
        time_range="any", ss="moderate", auth_enabled=True,
    )
    assert "Log out" in with_auth_html
    dbg_html = rd.rank_debug("test", [], [], _fresh("ranking").load_config(), False, theme="dark")
    assert 'data-theme="dark"' in dbg_html and '<header class="top">' in dbg_html


def test_diversify_groups_by_apex_domain_and_caps_reference(env):
    merge_mod = _fresh("merge")
    ranking = _fresh("ranking")

    assert ranking.grouping_domain("en.wikipedia.org") == "wikipedia.org"
    assert ranking.grouping_domain("en.m.wikipedia.org") == "wikipedia.org"
    assert ranking.grouping_domain("simple.wikipedia.org") == "wikipedia.org"
    assert ranking.grouping_domain("docs.python.org") == "python.org"
    assert ranking.grouping_domain("news.bbc.co.uk") == "bbc.co.uk"
    assert ranking.grouping_domain("alice.github.io") == "alice.github.io"
    assert ranking.grouping_domain("fastapi.readthedocs.io") == "fastapi.readthedocs.io"

    def r(url, score):
        h = merge_mod.MergedHit(
            title=url, url=url, snippet="", engines=["brave"], score=score, best_rank=1,
            sources=[{"e": "brave", "r": 1}])
        return ranking.Ranked(hit=h, score=score)

    items = [
        r("https://en.wikipedia.org/wiki/Rust_(programming_language)", 1.0),
        r("https://en.m.wikipedia.org/wiki/Rust_syntax", 0.95),
        r("https://simple.wikipedia.org/wiki/Rust", 0.90),
        r("https://www.rust-lang.org/", 0.85),
        r("https://doc.rust-lang.org/book/", 0.80),
        r("https://blog.rust-lang.org/2026/01/release.html", 0.75),
        r("https://alice.github.io/rust-notes/", 0.70),
        r("https://bob.github.io/rust-guide/", 0.65),
    ]
    out = [x.hit.url for x in ranking.diversify(items, max_per_domain=2, max_per_reference=1)]
    # Only 1 wikipedia.org entry in the primary pass; 2 rust-lang.org entries; both github.io blogs kept.
    primary = out[:5]
    assert sum("wikipedia.org" in u for u in primary) == 1
    assert "https://en.wikipedia.org/wiki/Rust_(programming_language)" in primary
    assert sum("rust-lang.org" in u for u in primary) == 2
    assert "https://alice.github.io/rust-notes/" in primary
    assert "https://bob.github.io/rust-guide/" in primary
    # Deferred wikipedia + 3rd rust-lang.org entries follow in score order.
    assert "https://blog.rust-lang.org/2026/01/release.html" in out[5:]


# ---------------------------------------------- PR #2–#16 ported regressions
def test_pr2_annotated_query_params_and_validation(env):
    import inspect
    from fastapi.params import Param

    app_mod = _fresh("app")
    handlers = [
        app_mod.login_page, app_mod.search_page, app_mod.image_proxy,
        app_mod.preferences_get, app_mod.keys_get, app_mod.stats_page,
        app_mod.stats_feedback_page, app_mod.domains_get, app_mod.domains_export,
        app_mod.capsules_get, app_mod.bangs_get, app_mod.api_answer,
        app_mod.api_bangs, app_mod.debug_rank, app_mod.api_suggest,
        app_mod.api_search,
    ]
    for fn in handlers:
        sig = inspect.signature(fn)
        for name, param in sig.parameters.items():
            assert not isinstance(param.default, Param), f"{fn.__name__}.{name} still uses Query default"

    import base64
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    assert client.get("/api/search", headers=hdrs).status_code == 422
    assert client.get("/api/search?q=hi&page=99", headers=hdrs).status_code == 422
    assert client.get("/api/bangs?limit=99", headers=hdrs).status_code == 422
    assert client.get("/img", headers=hdrs).status_code == 422


def test_pr3_db_helper_wal_hardening_and_relative_path(env, tmp_path, monkeypatch):
    import stat

    db_mod = _fresh("db")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRIVET_DB", "relative.db")
    with db_mod.open_db("probe", lambda c: c.execute("CREATE TABLE IF NOT EXISTS t(x INT)")) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"
    rel_file = tmp_path / "relative.db"
    assert rel_file.exists()
    assert stat.S_IMODE(rel_file.stat().st_mode) == 0o600

    # reputation._conn() hardens a brand-new DB to 0600 and follows TRIVET_DB dynamically.
    rep_path = tmp_path / "rep_only.db"
    monkeypatch.setenv("TRIVET_DB", str(rep_path))
    rep = _fresh("reputation")
    with rep._conn() as conn:
        conn.execute("SELECT 1").fetchone()
    assert stat.S_IMODE(rep_path.stat().st_mode) == 0o600


def test_pr4_pr8_results_layout_pagination_and_empty_recovery(env, monkeypatch):
    from merge import MergedHit
    from providers import BY_NAME, EngineResult

    render = _fresh("render")
    specs = [BY_NAME["brave"], BY_NAME["serper"]]
    # Exact multiple last page (30 results, per=10, page=3): no Next link.
    hits = [MergedHit(title=f"R{i}", url=f"https://ex.test/{i}", snippet="s",
                      engines=["brave"], score=1.0, best_rank=i) for i in range(10)]
    html = render.results_page(
        q="rust", hits=hits, page=3, per=10, total_unique=30, elapsed=0.2,
        results=[EngineResult("brave", True, ms=200), EngineResult("serper", False, error="HTTP 401", ms=100)],
        engines_on={"brave", "serper"}, all_engines=specs, time_range="week",
        ss="moderate", error="Top notice",
    )
    assert '<main id="main" class="wrap" tabindex="-1">' in html
    header_end = html.index("</header>")
    assert 'role="alert">Top notice</div>' in html[header_end:]
    assert 'rel="next"' not in html
    assert "page 3 / 3" in html
    assert "↻ Refresh" in html
    assert "Manage API keys" in html
    assert html.index('class="filters"') < html.index('class="status"')
    assert 'class="status-main"' in html
    assert 'class="status-meta"' not in html
    assert 'class="pers-toggle' not in html

    with_rules = render.results_page(
        q="rust", hits=hits, page=1, per=10, total_unique=10, elapsed=0.2,
        results=[EngineResult("brave", True, ms=200)],
        engines_on={"brave"}, all_engines=specs, time_range="any", ss="moderate",
        user_rules={"example.com": "raise"},
    )
    assert 'class="pers-toggle on"' in with_rules
    unpers_html = render.results_page(
        q="rust", hits=hits, page=1, per=10, total_unique=10, elapsed=0.2,
        results=[EngineResult("brave", True, ms=200)],
        engines_on={"brave"}, all_engines=specs, time_range="any", ss="moderate",
        personalized=False,
    )
    assert 'class="pers-toggle is-off"' in unpers_html
    assert "Personalized: Off" in unpers_html

    # Exhausted page (page=5 on 20 results) shows Back to page 2 recovery pill.
    exhausted = render.results_page(
        q="rust", hits=[], page=5, per=10, total_unique=20, elapsed=0.1,
        results=[EngineResult("brave", True, ms=100)],
        engines_on={"brave"}, all_engines=specs, time_range="week", ss="moderate",
    )
    assert "Back to page 2" in exhausted
    assert "Any time" in exhausted
    assert "All engines" in exhausted
    assert 'class="diag" open' not in exhausted

    # Page-1 zero results offers filter recovery pills and auto-expands diagnostics.
    zero = render.results_page(
        q="rust", hits=[], page=1, per=10, total_unique=0, elapsed=0.1,
        results=[EngineResult("brave", True, ms=100)],
        engines_on={"brave"}, all_engines=specs, time_range="day", ss="moderate",
    )
    assert "Any time" in zero and "All engines" in zero and "Refresh results" in zero
    assert 'class="diag" open' in zero


def test_pr5_local_csrf_same_origin_key_sources_and_banners(env, tmp_path, monkeypatch):
    import re

    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    env.setenv("SERPER_API_KEY", "serper-env-12345")
    prov = _fresh("providers")
    env_map, sources = prov.load_env_with_sources()
    assert env_map["SERPER_API_KEY"] == "serper-env-12345"
    assert sources["SERPER_API_KEY"] == "env"

    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)
    kpage = client.get("/settings/keys")
    assert kpage.status_code == 200
    assert "tv_csrf" in client.cookies
    assert "Active ···2345" in kpage.text
    assert "Environment" in kpage.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', kpage.text).group(1)

    # Cross-origin POST is rejected.
    cross = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "save", "value": "brv-1234567890"},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert cross.status_code == 303 and "Cross-site" in cross.headers["location"]

    # Save + remove emits distinct ?removed= banner.
    saved = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "save", "value": "brv-1234567890"},
        follow_redirects=False,
    )
    assert saved.status_code == 303 and "saved=BRAVE_API_KEY" in saved.headers["location"]
    removed = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "delete"},
        follow_redirects=False,
    )
    assert removed.status_code == 303 and "removed=BRAVE_API_KEY" in removed.headers["location"]
    rm_page = client.get(removed.headers["location"])
    assert "Removed BRAVE_API_KEY from saved keys." in rm_page.text
    assert 'class="rm-msg"' in rm_page.text

    # Disabled storage banner includes copyable export command.
    render = _fresh("render")
    disabled_html = render.keys_page([app_mod.BY_NAME["brave"]], {}, False, "tok")
    assert "export TRIVET_SECRET_KEY=" in disabled_html


def test_pr6_pr15_triggered_canonical_citations_quick_bang_and_auto_split(env, monkeypatch):
    import base64
    from answers import AnswerResult, Citation

    answers = _fresh("answers")
    assert not answers.triggered("???")
    assert not answers.triggered("  ? ")
    assert answers.triggered("Rust lifetimes?")

    render = _fresh("render")
    res = AnswerResult(
        "exa", "Claim [1][3][4].",
        [
            Citation("First", "https://one.example/a"),
            Citation("Bad", "javascript:alert(1)"),
            Citation("Second", "https://two.example/b"),
            Citation("Dup", "https://one.example/a"),
        ],
        ms=300,
    )
    html = render._quick_answer(res, query="claim")
    assert "class=\"qcopy\"" in html
    assert "[1]" in html and "[2]" in html and "[3]" not in html and "[4]" not in html
    assert "2 sources" in html

    err_html = render._quick_answer(AnswerResult("exa", error="Timed out.", ms=400), query="claim")
    assert 'data-answer-retry="1"' in err_html
    assert "Switch provider" in err_html

    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["exa"], app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"EXA_API_KEY": "k", "BRAVE_API_KEY": "b"}
    assert app_mod._strip_quick_bang("!quick python asyncio") == ("python asyncio", True)

    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    # Punctuation-only /api/answer returns 400 with Cache-Control: no-store.
    bad_q = client.get("/api/answer?q=???", headers=hdrs)
    assert bad_q.status_code == 400
    assert bad_q.headers["cache-control"] == "no-store"

    # tv_answer=0 disables #qa-trigger on SERP and returns 403 on /api/answer with no-store.
    client.cookies.set("tv_answer", "0")
    off_ans = client.get("/api/answer?q=rust+lifetimes", headers=hdrs)
    assert off_ans.status_code == 403
    assert off_ans.headers["cache-control"] == "no-store"


def test_pr7_pr9_theme_nav_home_banner_and_session_days(env):
    import base64

    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["firecrawl"]]
    app_mod.ENV = {}
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    client.cookies.set("tv_theme", "dark")
    login_r = client.get("/login")
    assert 'data-theme="dark"' in login_r.text
    assert "for 90 days." in login_r.text

    env.setenv("TRIVET_SESSION_DAYS", "1")
    login_1 = client.get("/login")
    assert "for 1 day." in login_1.text

    home_r = client.get("/", headers=hdrs)
    assert "setup-banner" in home_r.text
    assert 'href="/settings/keys">API keys</a>' in home_r.text

    prefs_r = client.get("/preferences", headers=hdrs)
    assert 'aria-label="Primary"' in prefs_r.text
    assert 'class="on" aria-current="page" href="/preferences"' in prefs_r.text

    stats_r = client.get("/stats", headers=hdrs)
    assert 'data-theme="dark"' in stats_r.text
    assert 'class="on" aria-current="page" href="/stats"' in stats_r.text


def test_pr10_pr11_pr12_pr13_lightbox_prefs_and_filters(env):
    import base64
    import re
    from merge import MergedHit
    from providers import BY_NAME

    render = _fresh("render")
    # PR #10: dual thumb/preview, new_tab respected, omitted when hits empty.
    hit = MergedHit(title="Peak", url="https://img.example/page", snippet="",
                    engines=["brave"], score=1.0, best_rank=1,
                    image_url="https://img.example/full.jpg",
                    thumb_url="https://img.example/thumb.jpg", width=800, height=600)
    img_html = render.results_page(
        q="peak", hits=[hit], page=1, per=24, total_unique=1, elapsed=0.1,
        results=[], engines_on={"brave"}, all_engines=[BY_NAME["brave"]],
        time_range="any", ss="moderate", mode="images", new_tab=False,
    )
    assert 'data-thumb="' in img_html and 'data-preview="' in img_html
    assert 'class="ippage" href="#" rel="noopener"' in img_html
    empty_img = render.results_page(
        q="peak", hits=[], page=1, per=24, total_unique=0, elapsed=0.1,
        results=[], engines_on={"brave"}, all_engines=[BY_NAME["brave"]],
        time_range="any", ss="moderate", mode="images",
    )
    assert '<dialog id="ipreview"' not in empty_img

    # PR #13: _search_form preserves active filters + stats table accessibility.
    form_html = render._search_form("q", mode="images", time_range="month", ss="strict",
                                    engines_on={"brave"}, per=48, img_size="wide", personalized=False)
    for tok in ('name="tab" value="images"', 'name="time" value="month"', 'name="ss" value="strict"',
                'name="engines" value="brave"', 'name="per" value="48"',
                'name="size" value="wide"', 'name="personalized" value="0"'):
        assert tok in form_html
    stats_html = render.stats_page([], 24, {})
    assert 'tabindex="0" role="region"' in stats_html
    assert "position:sticky;left:0" in stats_html

    # PR #11 & #12: malformed tv_per doesn't 500, 0-rec callout, POST save + ?next=, CSRF-safe restore.
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["firecrawl"]]
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    client.cookies.set("tv_per", "abc")
    prefs = client.get("/preferences?next=/search%3Fq%3Drust", headers=hdrs)
    assert prefs.status_code == 200
    assert "Start here: ." not in prefs.text
    assert "No recommended fast engines have API keys yet." in prefs.text
    assert "Copy</button>" in prefs.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', prefs.text).group(1)

    saved = client.post(
        "/preferences",
        data={"csrf": csrf, "next": "/search?q=rust", "theme": "dark", "per": "20"},
        headers=hdrs, follow_redirects=False,
    )
    assert saved.status_code == 303
    assert "/preferences?saved=1" in saved.headers["location"]
    saved_page = client.get(saved.headers["location"], headers=hdrs)
    assert "Preferences saved." in saved_page.text
    assert "Back to search results" in saved_page.text

    # GET ?restore=<hash> must NOT mutate cookies.
    code = app_mod._encode_prefs_hash({"theme": "light", "per": "30"})
    get_res = client.get(f"/preferences?restore={code}", headers=hdrs)
    assert get_res.status_code == 200 and "set-cookie" not in get_res.headers
    post_res = client.post("/preferences",
                           data={"csrf": csrf, "action": "restore", "restore": code},
                           headers=hdrs, follow_redirects=False)
    assert post_res.status_code == 303 and "restored=1" in post_res.headers["location"]
    assert post_res.cookies["tv_theme"] == "light"
    assert post_res.cookies["tv_per"] == "30"


def test_validate_prefs_shared_across_form_post_and_restore(env, monkeypatch):
    import base64
    import json
    import re
    import prefs_store

    app_mod = _fresh("app")
    app_mod.ENGINES = [
        app_mod.BY_NAME["brave"],
        app_mod.BY_NAME["serper"],
        app_mod.BY_NAME["exa"],
    ]
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    prefs_page = client.get("/preferences", headers=hdrs)
    assert prefs_page.status_code == 200
    csrf = re.search(r'name="csrf" value="([^"]+)"', prefs_page.text).group(1)

    def _unquote_cookie(val: str) -> str:
        return val.strip('"').replace("\\054", ",")

    def _encode_raw(payload: dict) -> str:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    # 1. Form POST covering all 12 ALLOWED_KEYS with multi-value engines.
    form_resp = client.post(
        "/preferences",
        data={
            "csrf": csrf,
            "engines": ["brave", "exa"],
            "theme": "dark",
            "ss": "strict",
            "per": "20",
            "newtab": "1",
            "suggest": "1",
            "suggest_engine": "serper",
            "answer": "1",
            "answer_engine": "exa",
            "answer_auto": "1",
            "deep": "always",
            "affinity": "1",
        },
        headers=hdrs,
        follow_redirects=False,
    )
    assert form_resp.status_code == 303
    expected_form = {
        "engines": "brave,exa",
        "theme": "dark",
        "ss": "strict",
        "per": "20",
        "newtab": "1",
        "suggest": "1",
        "suggest_engine": "serper",
        "answer": "1",
        "answer_engine": "exa",
        "answer_auto": "1",
        "deep": "always",
        "affinity": "1",
    }
    assert set(expected_form) == prefs_store.ALLOWED_KEYS
    for k, v in expected_form.items():
        assert _unquote_cookie(form_resp.cookies[f"tv_{k}"]) == v
    assert prefs_store.load("admin") == expected_form

    # 2. Form POST edge cases: CSV engines, non-normalized engines (no strip/dedup),
    #    newtab truthiness vs strict == "1" for other flags, invalid per/theme/ss/deep.
    csv_resp = client.post(
        "/preferences",
        data={
            "csrf": csrf,
            "engines": " brave ,brave,brave,unknown",
            "theme": "sepia",
            "ss": "extreme",
            "per": "abc",
            "newtab": "yes",
            "suggest": "yes",
            "suggest_engine": "bogus",
            "answer": "0",
            "answer_engine": "exa",
            "answer_auto": "1",
            "deep": "sometimes",
            "affinity": "yes",
        },
        headers=hdrs,
        follow_redirects=False,
    )
    assert csv_resp.status_code == 303
    assert _unquote_cookie(csv_resp.cookies["tv_engines"]) == "brave,brave"
    assert _unquote_cookie(csv_resp.cookies["tv_theme"]) == ""
    assert csv_resp.cookies["tv_ss"] == "moderate"
    assert csv_resp.cookies["tv_per"] == "10"
    assert csv_resp.cookies["tv_newtab"] == "1"
    assert csv_resp.cookies["tv_suggest"] == "0"
    assert csv_resp.cookies["tv_suggest_engine"] == "auto"
    assert csv_resp.cookies["tv_answer"] == "0"
    assert csv_resp.cookies["tv_answer_auto"] == "0"
    assert csv_resp.cookies["tv_deep"] == "auto"
    assert csv_resp.cookies["tv_affinity"] == "0"

    # 3. Sync-code restore covering all 12 keys, stripping/deduping engines, JSON types.
    restore_payload = {
        "engines": " brave , exa , brave , bogus ",
        "theme": "light",
        "ss": "off",
        "per": 30,
        "newtab": True,
        "suggest": 1,
        "suggest_engine": "local",
        "answer": True,
        "answer_engine": "exa",
        "answer_auto": "1",
        "deep": "always",
        "affinity": True,
    }
    code = _encode_raw(restore_payload)
    res = client.post(
        "/preferences",
        data={"csrf": csrf, "action": "restore", "restore": code},
        headers=hdrs,
        follow_redirects=False,
    )
    assert res.status_code == 303 and "restored=1" in res.headers["location"]
    expected_restore = {
        "engines": "brave,exa",
        "theme": "light",
        "ss": "off",
        "per": "30",
        "newtab": "1",
        "suggest": "1",
        "suggest_engine": "local",
        "answer": "1",
        "answer_engine": "exa",
        "answer_auto": "1",
        "deep": "always",
        "affinity": "1",
    }
    for k, v in expected_restore.items():
        assert _unquote_cookie(res.cookies[f"tv_{k}"]) == v
    assert prefs_store.load("admin") == expected_restore

    # 4. Restore edge cases: JSON null per, strict _pref_flag for newtab, list engines dedup.
    edge_code = _encode_raw({
        "engines": [" serper ", "serper", "unknown"],
        "per": None,
        "newtab": "yes",
        "answer": False,
        "answer_auto": True,
    })
    edge_res = client.post(
        "/preferences",
        data={"csrf": csrf, "action": "restore", "restore": edge_code},
        headers=hdrs,
        follow_redirects=False,
    )
    assert edge_res.status_code == 303
    assert edge_res.cookies["tv_engines"] == "serper"
    assert edge_res.cookies["tv_per"] == "10"
    assert edge_res.cookies["tv_newtab"] == "0"
    assert edge_res.cookies["tv_answer"] == "0"
    assert edge_res.cookies["tv_answer_auto"] == "0"

    # 5. Missing provider keys gate answer and suggest (except local suggest) on both paths.
    app_mod.ENGINES = []
    monkeypatch.setattr(app_mod, "_suggest_providers", lambda: [])
    no_prov_form = client.post(
        "/preferences",
        data={
            "csrf": csrf,
            "suggest": "1",
            "suggest_engine": "serper",
            "answer": "1",
            "answer_engine": "exa",
            "answer_auto": "1",
        },
        headers=hdrs,
        follow_redirects=False,
    )
    assert no_prov_form.cookies["tv_suggest"] == "0"
    assert no_prov_form.cookies["tv_suggest_engine"] == "auto"
    assert no_prov_form.cookies["tv_answer"] == "0"
    assert no_prov_form.cookies["tv_answer_engine"].strip('"') == ""
    assert no_prov_form.cookies["tv_answer_auto"] == "0"

    local_code = _encode_raw({
        "suggest": True,
        "suggest_engine": "local",
        "answer": True,
        "answer_engine": "exa",
        "answer_auto": True,
    })
    no_prov_restore = client.post(
        "/preferences",
        data={"csrf": csrf, "action": "restore", "restore": local_code},
        headers=hdrs,
        follow_redirects=False,
    )
    assert no_prov_restore.cookies["tv_suggest"] == "1"
    assert no_prov_restore.cookies["tv_suggest_engine"] == "local"
    assert no_prov_restore.cookies["tv_answer"] == "0"
    assert no_prov_restore.cookies["tv_answer_engine"].strip('"') == ""
    assert no_prov_restore.cookies["tv_answer_auto"] == "0"


def test_pr14_classify_error_cooldown_cache_and_stats_latest(env, monkeypatch):
    import asyncio
    from providers import BY_NAME, EngineResult, Hit

    render = _fresh("render")
    assert render.classify_error("cooldown (29m left · HTTP 401)") == "auth"
    assert render.classify_error("HTTP 429") == "quota"
    assert render.classify_error("timeout") == "timeout"

    st = _fresh("stats")
    st.record_call("brave", 100, False, "HTTP 429")
    st.record_call("brave", 100, False, "HTTP 429")
    st.record_call("brave", 100, False, "HTTP 503")
    rows = {r["engine"]: r for r in st.summary(24)}
    assert rows["brave"]["last_error"] == "HTTP 503"

    # Healthy engine stays cached while another is in cooldown, and invalidates on recovery.
    app_mod = _fresh("app")
    app_mod.providers.breaker_reset()
    app_mod.ENGINES = [BY_NAME["brave"], BY_NAME["serper"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b", "SERPER_API_KEY": "s"}
    calls = {"brave": 0, "serper": 0}

    async def fake_run(cli, spec, query, limit, env, timeout, opts, mode="web", bypass_breaker=False):
        calls[spec.name] += 1
        if spec.name == "serper":
            app_mod.providers._breaker_record_fail("serper", "HTTP 401", status_code=401, mode=mode)
            st_b = app_mod.providers.breaker_status("serper", mode=mode)
            return EngineResult("serper", ok=False, error="HTTP 401", ms=50,
                                cooldown_s=float(st_b["remaining_s"]) if st_b else None)
        return EngineResult("brave", ok=True, ms=40,
                            hits=[Hit("OK", "https://ok.example/a", "snip", "brave", 1)])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    r1 = asyncio.run(app_mod.search("hello", ["brave", "serper"], 1, 10, "moderate", "any"))
    assert r1["cached_age"] is None
    assert calls["brave"] == 1 and calls["serper"] == 1

    # Second run hits cache (brave not re-billed) while serper stays in cooldown.
    r2 = asyncio.run(app_mod.search("hello", ["brave", "serper"], 1, 10, "moderate", "any"))
    assert r2["cached_age"] is not None
    assert calls["brave"] == 1

    # After breaker recovery, cache invalidates automatically.
    app_mod.providers.breaker_reset("serper")
    r3 = asyncio.run(app_mod.search("hello", ["brave", "serper"], 1, 10, "moderate", "any"))
    assert r3["cached_age"] is None
    assert calls["brave"] == 2 and calls["serper"] == 2


def test_pr16_domain_validation_pin_tier_smallweb_and_unpersonalized(env, monkeypatch):
    import base64
    from merge import MergedHit
    from providers import BY_NAME, EngineResult, Hit
    from reputation import Reputation

    doms = _fresh("domains")
    assert doms.normalize_domain("ftp://example.com") == ""
    assert doms.normalize_domain("user@example.com") == ""
    assert doms.normalize_domain("127.0.0.1") == ""
    assert doms.normalize_domain("a.b") == ""
    assert doms.normalize_domain("www.com") == "www.com"
    assert doms.normalize_domain("example.com:99999") == ""
    doms.set_rule("foo.example", "block")
    doms.set_rule("foo.example", "normal")
    assert doms.rules_map() == {}

    ranking = _fresh("ranking")
    h_low = MergedHit("Low", "https://pin.example/a", "python docs", ["brave"], 0.1, 10)
    h_high = MergedHit("High", "https://norm.example/b", "python docs", ["brave"], 1.0, 1)
    reps = {"pin.example": Reputation(domain="pin.example", category="spam", source="list")}
    ranked = ranking.rank([h_low, h_high], "python", reputation=reps,
                          user_rules={"pin.example": "pin"})
    assert ranked[0].hit.domain == "pin.example"
    assert ranked[0].features.reputation == "none"

    app_mod = _fresh("app")
    app_mod.ENGINES = [BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b"}
    doms.set_rule("blocked.example", "block")
    monkeypatch.setattr(app_mod.smallweb, "is_small", lambda host: host == "indie.example")

    async def fake_run(cli, spec, query, limit, env, timeout, opts, mode="web"):
        return EngineResult("brave", ok=True, ms=20, hits=[
            Hit("Indie", "https://indie.example/post", "python post", "brave", 1),
            Hit("Blocked", "https://blocked.example/post", "python post", "brave", 2),
        ])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    r_pers = client.get("/search?q=python&engines=brave", headers=hdrs)
    assert "Small Web" in r_pers.text
    assert "Exclude this site" in r_pers.text
    assert "1 blocked" in r_pers.text
    assert "Blocked" not in r_pers.text

    r_unpers = client.get("/search?q=python&engines=brave&personalized=0", headers=hdrs)
    assert "Blocked" in r_unpers.text
    assert "unpersonalized" in r_unpers.text
    assert doms.rules_map() == {"blocked.example": "block"}

    api_unpers = client.get("/api/search?q=python&engines=brave&personalized=0", headers=hdrs)
    assert api_unpers.json()["personalized"] is False
    assert any(h["url"] == "https://blocked.example/post" for h in api_unpers.json()["results"])


def test_debug_rank_enforces_shared_search_rate_limit(env, monkeypatch):
    import base64
    from providers import BY_NAME, EngineResult, Hit

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b"}

    calls = 0

    async def fake_run(cli, spec, query, limit, env, timeout, opts, mode="web"):
        nonlocal calls
        calls += 1
        return EngineResult("brave", ok=True, ms=10, hits=[
            Hit("Example", "https://example.com/a", "test snippet", "brave", 1),
        ])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # Empty queries do not consume search rate-limit quota.
    for path in ("/debug/rank", "/debug/rank?q=", "/debug/rank?q=+%20"):
        r_empty = client.get(path, headers=hdrs)
        assert r_empty.status_code == 200
        assert "Add ?q=your+query" in r_empty.text
    assert app_mod._RECENT == {}
    assert calls == 0

    # Non-empty queries consume the shared search rate-limit bucket up to RATE_LIMIT.
    for _ in range(app_mod.RATE_LIMIT):
        r = client.get("/debug/rank?q=test&nocache=1", headers=hdrs)
        assert r.status_code == 200

    calls_at_limit = calls
    assert calls_at_limit > 0

    # Exceeding RATE_LIMIT returns 429 with Retry-After: 60 and does not call engines.
    r_limited = client.get("/debug/rank?q=test&nocache=1", headers=hdrs)
    assert r_limited.status_code == 429
    assert r_limited.headers.get("retry-after") == "60"
    assert "Too many searches" in r_limited.text
    assert calls == calls_at_limit

    # Bucket is shared with /api/search for the same caller.
    r_api = client.get("/api/search?q=test", headers=hdrs)
    assert r_api.status_code == 429
    assert r_api.headers.get("retry-after") == "60"

    # Empty query remains unthrottled even after the search bucket is exhausted.
    r_empty_after = client.get("/debug/rank?q=", headers=hdrs)
    assert r_empty_after.status_code == 200
    assert "Add ?q=your+query" in r_empty_after.text


def test_provider_time_range_safesearch_and_firecrawl_auth_headers(env):
    import asyncio
    import json
    import httpx

    providers = _fresh("providers")
    seen: list[tuple[str, str, dict[str, str], dict[str, str], dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode()) if request.content else {}
        seen.append((
            request.method,
            str(request.url).split("?", 1)[0],
            dict(request.url.params),
            {k.lower(): v for k, v in request.headers.items()},
            body,
        ))
        url = str(request.url)
        if "api.search.brave.com/res/v1/web/search" in url:
            return httpx.Response(200, json={"web": {"results": []}})
        if "api.search.brave.com/res/v1/images/search" in url:
            return httpx.Response(200, json={"results": []})
        if "api.search.brave.com/res/v1/news/search" in url:
            return httpx.Response(200, json={"results": []})
        if "api.tavily.com/search" in url:
            return httpx.Response(200, json={"results": []})
        if "google.serper.dev/search" in url:
            return httpx.Response(200, json={"organic": []})
        if "google.serper.dev/images" in url:
            return httpx.Response(200, json={"images": []})
        if "google.serper.dev/news" in url:
            return httpx.Response(200, json={"news": []})
        if "api.firecrawl.dev/v2/search" in url:
            return httpx.Response(200, json={"data": {"web": [], "images": [], "news": []}})
        raise AssertionError(f"unexpected URL: {url}")

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            # Brave web, images (moderate -> strict, off -> off), and news
            await providers.brave(client, "rust", 10, "b-key",
                                  providers.QueryOpts(time_range="week", safesearch="moderate"))
            await providers.brave_images(client, "rust", 150, "b-key",
                                         providers.QueryOpts(time_range="month", safesearch="moderate"))
            await providers.brave_images(client, "rust", 10, "b-key",
                                         providers.QueryOpts(time_range="any", safesearch="off"))
            await providers.brave_news(client, "rust", 10, "b-key",
                                       providers.QueryOpts(time_range="day", safesearch="strict"))

            # Tavily web and news day counts
            await providers.tavily(client, "rust", 10, "t-key",
                                   providers.QueryOpts(time_range="year"))
            await providers.tavily_news(client, "rust", 10, "t-key",
                                        providers.QueryOpts(time_range="any"))

            # Serper web, images, and news (tbs + safe="active" only when strict)
            await providers.serper(client, "rust", 10, "s-key",
                                   providers.QueryOpts(time_range="day", safesearch="strict"))
            await providers.serper_images(client, "rust", 150, "s-key",
                                          providers.QueryOpts(time_range="week", safesearch="moderate"))
            await providers.serper_news(client, "rust", 10, "s-key",
                                        providers.QueryOpts(time_range="any", safesearch="off"))

            # Firecrawl web, images, and news (tbs + conditional Authorization header)
            await providers.firecrawl(client, "rust", 10, "",
                                      providers.QueryOpts(time_range="month"))
            await providers.firecrawl_images(client, "rust", 80, "fc-key",
                                             providers.QueryOpts(time_range="year"))
            await providers.firecrawl_news(client, "rust", 80, "",
                                           providers.QueryOpts(time_range="any"))

    asyncio.run(exercise())

    # Brave assertions
    _, u0, p0, h0, _ = seen[0]
    assert u0 == "https://api.search.brave.com/res/v1/web/search"
    assert p0["freshness"] == "pw" and p0["safesearch"] == "moderate"
    assert h0["x-subscription-token"] == "b-key"

    _, u1, p1, _, _ = seen[1]
    assert u1 == "https://api.search.brave.com/res/v1/images/search"
    assert p1["freshness"] == "pm" and p1["safesearch"] == "strict" and p1["count"] == "100"

    _, _, p2, _, _ = seen[2]
    assert "freshness" not in p2 and p2["safesearch"] == "off"

    _, u3, p3, _, _ = seen[3]
    assert u3 == "https://api.search.brave.com/res/v1/news/search"
    assert p3["freshness"] == "pd" and p3["safesearch"] == "strict"

    # Tavily assertions
    assert seen[4][4]["days"] == 366
    assert "days" not in seen[5][4] and seen[5][4]["topic"] == "news"

    # Serper assertions
    _, u6, _, h6, b6 = seen[6]
    assert u6 == "https://google.serper.dev/search"
    assert h6["x-api-key"] == "s-key"
    assert b6["tbs"] == "qdr:d" and b6["safe"] == "active" and b6["num"] == 10

    _, u7, _, _, b7 = seen[7]
    assert u7 == "https://google.serper.dev/images"
    assert b7["tbs"] == "qdr:w" and "safe" not in b7 and b7["num"] == 100

    _, u8, _, _, b8 = seen[8]
    assert u8 == "https://google.serper.dev/news"
    assert "tbs" not in b8 and "safe" not in b8 and b8["num"] == 10

    # Firecrawl assertions
    _, u9, _, h9, b9 = seen[9]
    assert u9 == "https://api.firecrawl.dev/v2/search"
    assert "authorization" not in h9
    assert b9["tbs"] == "qdr:m" and "sources" not in b9 and b9["limit"] == 10

    _, u10, _, h10, b10 = seen[10]
    assert u10 == "https://api.firecrawl.dev/v2/search"
    assert h10["authorization"] == "Bearer fc-key"
    assert b10["tbs"] == "qdr:y" and b10["sources"] == ["images"] and b10["limit"] == 50

    _, u11, _, h11, b11 = seen[11]
    assert u11 == "https://api.firecrawl.dev/v2/search"
    assert "authorization" not in h11
    assert "tbs" not in b11 and b11["sources"] == ["news"] and b11["limit"] == 50


def test_news_adapters_normalize_hits_densely_and_clean_fields(env):
    import asyncio
    import httpx

    providers = _fresh("providers")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.search.brave.com/res/v1/news/search" in url:
            return httpx.Response(200, json={"results": [
                "not-a-dict",
                {"url": "javascript:alert(1)", "title": "XSS"},
                {
                    "url": "https://lwn.net/Articles/100",
                    "title": "Linux Kernel 7.2 Released Today",
                    "description": "Linux Kernel 7.2 Released Today - <b>Big</b> changes landed.",
                    "page_age": "2026-11-10T12:00:00",
                    "age": "6 hours ago",
                    "profile": {"name": "<b>LWN.net</b>"},
                },
                {
                    "url": "https://phoronix.com/news/200",
                    "title": "Mesa Driver Update",
                    "description": "Performance gains across GPUs.",
                    "age": "2 hours ago",
                    "profile": "unexpected-string",
                },
            ]})
        if "google.serper.dev/news" in url:
            return httpx.Response(200, json={"news": [
                None,
                {"link": "data:text/html,bad", "title": "Bad"},
                {
                    "link": "https://arstechnica.com/story-1",
                    "title": "Ars Story Headline Here",
                    "snippet": "Ars Story Headline Here — Detailed reporting follows.",
                    "date": "3 hours ago",
                    "source": "Ars Technica",
                },
                {
                    "url": "https://example.org/fallback-url",
                    "title": "Fallback URL Story",
                    "snippet": "Uses **url** when link is absent.",
                    "date": "1 day ago",
                    "source": "Example News",
                },
            ]})
        if "api.firecrawl.dev/v2/search" in url:
            return httpx.Response(200, json={"data": {"news": [
                42,
                {"url": "ftp://example.com/nope", "title": "Bad scheme"},
                {
                    "url": "https://news.example/one",
                    "title": "Firecrawl Primary Headline",
                    "snippet": "Firecrawl Primary Headline: Actual summary text.",
                    "date": "4 hours ago",
                },
                {
                    "url": "https://news.example/two",
                    "title": "",
                    "description": "Falls back to **description** field.",
                    "date": "2 days ago",
                },
            ]}})
        raise AssertionError(f"unexpected URL: {url}")

    async def exercise():
        opts = providers.QueryOpts(time_range="week")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            b_hits, b_cost = await providers.brave_news(client, "linux", 10, "b-key", opts)
            s_hits, s_cost = await providers.serper_news(client, "linux", 10, "s-key", opts)
            f_hits, f_cost = await providers.firecrawl_news(client, "linux", 10, "", opts)
            return (b_hits, b_cost), (s_hits, s_cost), (f_hits, f_cost)

    (b_hits, b_cost), (s_hits, s_cost), (f_hits, f_cost) = asyncio.run(exercise())

    # Brave news
    assert b_cost is None
    assert [h.rank for h in b_hits] == [1, 2]
    assert b_hits[0].engine == "brave"
    assert b_hits[0].url == "https://lwn.net/Articles/100"
    assert b_hits[0].snippet == "Big changes landed."
    assert b_hits[0].published == "2026-11-10T12:00:00"  # page_age preferred over age
    assert b_hits[0].source_name == "LWN.net"
    assert b_hits[1].published == "2 hours ago"          # falls back to age
    assert b_hits[1].source_name == ""                   # non-dict profile handled safely

    # Serper news
    assert s_cost is None
    assert [h.rank for h in s_hits] == [1, 2]
    assert s_hits[0].engine == "serper"
    assert s_hits[0].url == "https://arstechnica.com/story-1"
    assert s_hits[0].snippet == "Detailed reporting follows."
    assert s_hits[0].published == "3 hours ago"
    assert s_hits[0].source_name == "Ars Technica"
    assert s_hits[1].url == "https://example.org/fallback-url"
    assert s_hits[1].snippet == "Uses url when link is absent."
    assert s_hits[1].source_name == "Example News"

    # Firecrawl news
    assert f_cost is None
    assert [h.rank for h in f_hits] == [1, 2]
    assert f_hits[0].engine == "firecrawl"
    assert f_hits[0].snippet == "Actual summary text."
    assert f_hits[0].published == "4 hours ago"
    assert f_hits[0].source_name == ""
    assert f_hits[1].title == "https://news.example/two"
    assert f_hits[1].snippet == "Falls back to description field."
    assert f_hits[1].source_name == ""


def test_clicks_prune_uses_ts_index(env):
    fb = _fresh("feedback")
    with fb._conn() as conn:
        rows = conn.execute(
            "EXPLAIN QUERY PLAN DELETE FROM clicks WHERE ts < ?",
            (0.0,),
        ).fetchall()
    plan = " ".join(str(row[-1]) for row in rows)
    assert "idx_click_ts" in plan
    assert "SCAN clicks" not in plan


def test_feedback_prune_respects_retention_days(env):
    import time

    fb = _fresh("feedback")
    now = time.time()
    expired_ts = now - (fb.RETENTION_DAYS + 1) * 86400
    recent_ts = now - (fb.RETENTION_DAYS - 1) * 86400

    with fb._conn() as conn:
        conn.executemany(
            "INSERT INTO impressions (impression_id, ts, query, ranker, engines,"
            " position, url, domain, score, features, is_test)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [
                ("imp_old", expired_ts, "old query", "v1", "brave", 1,
                 "https://old.example/a", "old.example", 0.5, "{}", 0),
                ("imp_new", recent_ts, "new query", "v1", "brave", 1,
                 "https://new.example/a", "new.example", 0.5, "{}", 0),
            ],
        )
        conn.executemany(
            "INSERT INTO clicks (ts, impression_id, position, url, is_test)"
            " VALUES (?,?,?,?,?)",
            [
                (expired_ts, "imp_old", 1, "https://old.example/a", 0),
                (recent_ts, "imp_new", 1, "https://new.example/a", 0),
            ],
        )
        fb._prune(conn)
        imp_ids = [r[0] for r in conn.execute("SELECT impression_id FROM impressions").fetchall()]
        click_ids = [r[0] for r in conn.execute("SELECT impression_id FROM clicks").fetchall()]

    assert imp_ids == ["imp_new"]
    assert click_ids == ["imp_new"]


# --------------------------------------------------------------- RemoteDataset
class _FakeHTTPResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self, n: int = -1) -> bytes:
        return self._payload if n < 0 else self._payload[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_remote_dataset_atomic_refresh_and_failure_cleanup(env, tmp_path, monkeypatch):
    import urllib.error
    import urllib.request

    ds_mod = _fresh("dataset")
    target = tmp_path / "nested" / "items.txt"

    def parse_lines(path: str) -> list[str]:
        with open(path) as fh:
            return [line.strip() for line in fh if line.strip()]

    ds = ds_mod.RemoteDataset("https://example.test/items.txt", str(target), 7, parse_lines, [])

    # Initial refresh creates parent directories and atomically writes the file.
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda url, timeout=30: _FakeHTTPResponse(b"alpha\nbeta\n"),
    )
    assert ds.refresh() == 2
    assert target.read_text() == "alpha\nbeta\n"
    assert ds.size() == 2
    assert [p.name for p in target.parent.iterdir()] == ["items.txt"]

    # Network failure preserves the previous cached file and leaves no .tmp files.
    def fail_open(url, timeout=30):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(urllib.request, "urlopen", fail_open)
    assert ds.refresh() == 0
    assert target.read_text() == "alpha\nbeta\n"
    assert ds.load() == ["alpha", "beta"]
    assert [p.name for p in target.parent.iterdir()] == ["items.txt"]

    # Failure during os.replace cleans up the .tmp file and preserves existing data.
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda url, timeout=30: _FakeHTTPResponse(b"gamma\n"),
    )
    monkeypatch.setattr(ds_mod.os, "replace", lambda src, dst: (_ for _ in ()).throw(OSError("disk full")))
    assert ds.refresh() == 0
    assert target.read_text() == "alpha\nbeta\n"
    assert [p.name for p in target.parent.iterdir()] == ["items.txt"]

    # Oversized response is rejected without touching the existing file.
    capped = ds_mod.RemoteDataset("https://example.test/items.txt", str(target), 7, parse_lines, [], max_bytes=4)
    assert capped.refresh() == 0
    assert target.read_text() == "alpha\nbeta\n"


def test_remote_dataset_mtime_cache_invalidation_and_ensure(env, tmp_path, monkeypatch):
    import time
    import urllib.request

    ds_mod = _fresh("dataset")
    target = tmp_path / "cached.txt"
    parse_calls = 0

    def parse_lines(path: str) -> list[str]:
        nonlocal parse_calls
        parse_calls += 1
        with open(path) as fh:
            text = fh.read()
        if "BAD" in text:
            raise ValueError("corrupt")
        return [line.strip() for line in text.splitlines() if line.strip()]

    ds = ds_mod.RemoteDataset("https://example.test/cached.txt", str(target), 7, parse_lines, [])

    # Missing file returns empty without invoking parser.
    assert ds.load() == []
    assert ds.size() == 0
    assert parse_calls == 0

    # First load parses; second load with same mtime hits cache.
    target.write_text("one\ntwo\n")
    assert ds.load() == ["one", "two"]
    assert ds.load() == ["one", "two"]
    assert parse_calls == 1

    # Updating mtime invalidates cache and reloads.
    target.write_text("one\ntwo\nthree\n")
    st = target.stat()
    os.utime(target, (st.st_atime, st.st_mtime + 10))
    assert ds.load() == ["one", "two", "three"]
    assert parse_calls == 2

    # Explicit invalidate() forces a re-parse even at the same mtime.
    ds.invalidate()
    assert ds.load() == ["one", "two", "three"]
    assert parse_calls == 3

    # Parser ValueError returns empty collection.
    target.write_text("BAD\n")
    os.utime(target, (st.st_atime, st.st_mtime + 20))
    assert ds.load() == []

    # ensure() skips refresh when fresh, refreshes when stale or missing.
    refresh_calls = 0

    def fake_open(url, timeout=30):
        nonlocal refresh_calls
        refresh_calls += 1
        return _FakeHTTPResponse(b"fresh\n")

    monkeypatch.setattr(urllib.request, "urlopen", fake_open)
    target.write_text("ok\n")
    now = time.time()
    os.utime(target, (now, now))
    ds.ensure()
    assert refresh_calls == 0

    # Make file older than max_age_days -> ensure() refreshes.
    old = now - 8 * 86400
    os.utime(target, (old, old))
    ds.ensure()
    assert refresh_calls == 1
    assert ds.load() == ["fresh"]

    # Missing file -> ensure() refreshes.
    target.unlink()
    ds.ensure()
    assert refresh_calls == 2
    assert ds.load() == ["fresh"]

    # Explicit max_age_days=0 refreshes a file older than 0 seconds.
    os.utime(target, (now - 5, now - 5))
    ds.ensure(max_age_days=0)
    assert refresh_calls == 3


def test_bangs_and_smallweb_delegate_to_remote_dataset(env, tmp_path, monkeypatch):
    import json
    import urllib.request

    b = _fresh("bangs")
    sw = _fresh("smallweb")
    bfile = tmp_path / "bangs.json"
    swfile = tmp_path / "smallweb.txt"
    monkeypatch.setattr(b, "PATH", str(bfile))
    monkeypatch.setattr(sw, "PATH", str(swfile))

    bang_payload = json.dumps([
        {"t": "w", "ts": ["wiki"], "s": "Wikipedia", "d": "en.wikipedia.org",
         "u": "https://en.wikipedia.org/w/index.php?search={{{s}}}"},
        {"t": "gh", "s": "GitHub", "d": "github.com",
         "u": "https://github.com/search?q={{{s}}}"},
    ]).encode()
    sw_payload = (
        "# comment line\n"
        "https://www.indieblog.org/feed.xml\n"
        "https://feeds.personal.dev/atom.xml\n"
        "https://feeds.feedburner.com/someblog\n"
        "https://medium.com/feed/@someone\n"
    ).encode()

    def fake_open(url, timeout=30):
        if url == b.URL:
            return _FakeHTTPResponse(bang_payload)
        if url == sw.URL:
            return _FakeHTTPResponse(sw_payload)
        raise AssertionError(url)

    monkeypatch.setattr(urllib.request, "urlopen", fake_open)

    # Missing files return empty / 0 before refresh.
    assert b.size() == 0
    assert b.resolve("!w python") is None
    assert sw.size() == 0
    assert sw.is_small("indieblog.org") is False

    # ensure() populates missing datasets via RemoteDataset.refresh().
    b.ensure()
    sw.ensure()
    assert b.size() == 3                     # w, wiki, gh
    assert sw.size() == 3                    # indieblog.org, feeds.personal.dev, personal.dev

    # bangs.resolve handles leading, trailing, alias, bare trigger, and quoted queries.
    assert b.resolve("!w python")["url"] == "https://en.wikipedia.org/w/index.php?search=python"
    assert b.resolve("rust !gh")["url"] == "https://github.com/search?q=rust"
    assert b.resolve("!wiki fedora")["trigger"] == "wiki"
    assert b.resolve("!gh")["url"] == "https://github.com"
    assert b.resolve('"!w python"') is None
    assert b.resolve("!unknown query") is None

    # smallweb.is_small normalizes www/port/case, strips feed subdomains, excludes shared proxies.
    assert sw.is_small("indieblog.org") is True
    assert sw.is_small("WWW.INDIEBLOG.ORG:443") is True
    assert sw.is_small("personal.dev") is True
    assert sw.is_small("feeds.personal.dev") is True
    assert sw.is_small("sub.indieblog.org") is False
    assert sw.is_small("feeds.feedburner.com") is False
    assert sw.is_small("medium.com") is False


def test_recent_prefixes_covering_index_plan_and_semantics(env):
    import sqlite3

    db_mod = _fresh("db")
    db_mod.reset_init_cache()
    db_file = db_mod.db_path()

    # Simulate a pre-existing DB created before idx_queries_query_created existed.
    conn = sqlite3.connect(db_file)
    conn.execute("""
        CREATE TABLE queries (
            key        TEXT PRIMARY KEY,
            query      TEXT NOT NULL,
            payload    TEXT NOT NULL,
            created_at REAL NOT NULL
        )""")
    conn.execute("CREATE INDEX idx_created ON queries(created_at)")
    conn.commit()
    conn.close()

    cache_mod = _fresh("cache")

    # Opening via cache._connect() must auto-create the covering index.
    with cache_mod._connect() as c:
        indexes = {
            r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='queries'"
            ).fetchall()
        }
        assert "idx_queries_query_created" in indexes

        plan_rows = [
            r[3] for r in c.execute(
                "EXPLAIN QUERY PLAN SELECT query, MAX(created_at) AS ts FROM queries "
                "WHERE query COLLATE NOCASE > ? AND query COLLATE NOCASE <= ? "
                "GROUP BY query COLLATE NOCASE ORDER BY ts DESC LIMIT ?",
                ("pyth", "pyth\U0010ffff", 8),
            ).fetchall()
        ]
        plan_text = " | ".join(plan_rows)
        assert "SEARCH queries USING COVERING INDEX idx_queries_query_created" in plan_text
        assert "SCAN queries" not in plan_text
        assert "USE TEMP B-TREE FOR GROUP BY" not in plan_text

        # Seed mixed-case, duplicate-recency, exact-match, and special-character rows.
        rows = [
            ("k_exact_lo", "python", "{}", 500.0),
            ("k_exact_hi", "PYTHON", "{}", 600.0),
            ("k_old", "Python Docs", "{}", 100.0),
            ("k_mid", "python asyncio", "{}", 200.0),
            ("k_new_dup", "python docs", "{}", 300.0),
            ("k_other", "pythoo unrelated", "{}", 400.0),
            ("k_at_ok", "a@example.com", "{}", 100.0),
            ("k_at_bracket", "a[bracket]", "{}", 200.0),
            ("k_at_alpha", "aAlpha", "{}", 300.0),
            ("k_pct_ok", "100% pure", "{}", 100.0),
            ("k_pct_wild", "1000 miles", "{}", 200.0),
            ("k_us_ok", "foo_bar", "{}", 100.0),
            ("k_us_wild", "fooa", "{}", 200.0),
            ("k_bs_ok", "c:\\users\\me", "{}", 100.0),
            ("k_bs_no", "c:users", "{}", 200.0),
        ]
        c.executemany(
            "INSERT INTO queries (key, query, payload, created_at) VALUES (?, ?, ?, ?)",
            rows,
        )

    # Exact matches (any case) excluded; grouped case-insensitively and ordered by MAX(created_at) DESC.
    py_res = cache_mod.recent_prefixes("PYTHON", limit=5)
    assert [q.lower() for q in py_res] == ["python docs", "python asyncio"]

    # Special characters are matched literally without wildcard expansion or NOCASE range leaks.
    assert cache_mod.recent_prefixes("a@", limit=5) == ["a@example.com"]
    assert cache_mod.recent_prefixes("100%", limit=5) == ["100% pure"]
    assert cache_mod.recent_prefixes("foo_", limit=5) == ["foo_bar"]
    assert cache_mod.recent_prefixes("c:\\", limit=5) == ["c:\\users\\me"]
    assert cache_mod.recent_prefixes("p", limit=5) == []


def test_api_suggest_local_mode_scans_once_and_returns_up_to_eight(env, monkeypatch):
    import base64

    db_mod = _fresh("db")
    db_mod.reset_init_cache()
    cache_mod = _fresh("cache")
    with cache_mod._connect() as c:
        c.executemany(
            "INSERT INTO queries (key, query, payload, created_at) VALUES (?, ?, ?, ?)",
            [(f"k{i}", f"rust async topic {i}", "{}", 100.0 + i) for i in range(10)],
        )

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    calls: list[tuple[str, int]] = []
    real_recent = app_mod.suggest.cache.recent_prefixes

    def spy_recent(prefix: str, limit: int = 5) -> list[str]:
        calls.append((prefix, limit))
        return real_recent(prefix, limit=limit)

    monkeypatch.setattr(app_mod.suggest.cache, "recent_prefixes", spy_recent)

    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    client.cookies.set("tv_suggest_engine", "local")
    resp = client.get("/api/suggest?q=rust+as", headers=hdrs)
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "private, max-age=30"
    suggestions = resp.json()["suggestions"]
    assert len(suggestions) == 8
    assert suggestions[0] == "rust async topic 9"
    assert calls == [("rust as", 8)]


def _legacy_domain_report(conn, fb, include_test: bool = False):
    flt = "" if include_test else "WHERE i.is_test = 0"
    q = f"""
        SELECT i.domain,
               COUNT(*) AS impressions,
               SUM(1.0 / (1.0 + 0.85 * MAX(0, i.position - 1))) AS eff_impressions,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        {flt}
        GROUP BY i.domain
        ORDER BY impressions DESC
    """
    out = []
    for domain, impressions, eff_impr, clicks in conn.execute(q):
        c = int(clicks or 0)
        impr = int(impressions or 0)
        eff = float(eff_impr or 0.0)
        smoothed = min(1.0, (c + fb.PRIOR_CTR * fb.PRIOR_WEIGHT) / (eff + fb.PRIOR_WEIGHT))
        out.append({"domain": domain, "impressions": impr,
                    "eff_impressions": round(eff, 2),
                    "clicks": c,
                    "ctr": round(c / impr, 3) if impr else 0.0,
                    "smoothed_ctr": round(smoothed, 3)})
    return out


def _assert_domain_parity(fb):
    with fb._conn() as conn:
        for include_test in (False, True):
            got = fb.domain_report(include_test=include_test)
            exp = _legacy_domain_report(conn, fb, include_test=include_test)
            assert [r["impressions"] for r in got] == [r["impressions"] for r in exp]
            assert {r["domain"]: r for r in got} == {r["domain"]: r for r in exp}
            assert fb.domain_affinity(include_test=include_test) == fb.domain_affinity_from_rows(exp)


def test_domain_stats_backfill_on_upgrade(env):
    import sqlite3
    import time

    db_mod = _fresh("db")
    db_path = db_mod.db_path()
    # Create a legacy database with impressions + clicks but no domain_stats table.
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE impressions (
            impression_id TEXT NOT NULL, ts REAL NOT NULL, query TEXT NOT NULL,
            ranker TEXT NOT NULL, engines TEXT NOT NULL, position INTEGER NOT NULL,
            url TEXT NOT NULL, domain TEXT NOT NULL, score REAL NOT NULL,
            features TEXT NOT NULL, is_test INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (impression_id, position)
        )""")
    conn.execute("""
        CREATE TABLE clicks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
            impression_id TEXT NOT NULL, position INTEGER NOT NULL,
            url TEXT NOT NULL, is_test INTEGER NOT NULL DEFAULT 0,
            UNIQUE (impression_id, position)
        )""")
    now = time.time()
    for i in range(6):
        conn.execute(
            "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"leg{i}", now, "q", "v1", "brave", 1, "https://alpha.example/a", "alpha.example", 0.5, "{}", 0),
        )
        conn.execute(
            "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"leg{i}", now, "q", "v1", "brave", 2, "https://beta.example/b", "beta.example", 0.4, "{}", 0),
        )
        conn.execute(
            "INSERT INTO clicks (ts, impression_id, position, url, is_test) VALUES (?,?,?,?,?)",
            (now, f"leg{i}", 2, "https://beta.example/b", 0),
        )
    # Include test-mode rows and a mismatched is_test click.
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("legtest", now, "q", "v1", "brave", 1, "https://beta.example/t", "beta.example", 0.5, "{}", 1),
    )
    conn.execute(
        "INSERT INTO clicks (ts, impression_id, position, url, is_test) VALUES (?,?,?,?,?)",
        (now, "legtest", 1, "https://beta.example/t", 1),
    )
    conn.execute(
        "INSERT INTO clicks (ts, impression_id, position, url, is_test) VALUES (?,?,?,?,?)",
        (now, "leg0", 1, "https://alpha.example/a", 1),  # mismatched is_test
    )
    conn.commit()
    conn.close()

    db_mod.reset_init_cache()
    fb = _fresh("feedback")
    _assert_domain_parity(fb)
    aff = fb.domain_affinity()
    assert aff["beta.example"] > 0
    assert aff["alpha.example"] < 0


def test_domain_stats_incremental_replace_click_and_prune_parity(env):
    import time

    fb = _fresh("feedback")
    rk = _fresh("ranking")
    mg = _fresh("merge")

    def mk_ranked(domain: str, path: str = "/p"):
        h = mg.MergedHit(title=domain, url=f"https://{domain}{path}",
                         snippet="docs", engines=["brave"], best_rank=1, score=0.5)
        return rk.Ranked(hit=h, score=0.5, features=rk.Features())

    # 1. Normal inserts + clicks + duplicate click + mismatched is_test click.
    for i in range(6):
        iid = f"inc{i}"
        fb.log_impression(iid, "q", "v1", ["brave"], [mk_ranked("cold.example"), mk_ranked("hot.example")])
        assert fb.log_click(iid, 2, "https://hot.example/p") is True
        # Duplicate click must be ignored and not double-counted.
        assert fb.log_click(iid, 2, "https://hot.example/p") is False
    # Mismatched is_test click: inserted in clicks table, but must not affect domain_stats.
    assert fb.log_click("inc0", 1, "https://cold.example/p", is_test=True) is True
    # Test-mode impressions & click.
    fb.log_impression("test1", "q", "v1", ["brave"], [mk_ranked("hot.example"), mk_ranked("testonly.example")], is_test=True)
    assert fb.log_click("test1", 1, "https://hot.example/p", is_test=True) is True
    _assert_domain_parity(fb)

    # 2. INSERT OR REPLACE collisions:
    #    - Replace an unclicked impression with a new domain (old domain drops to 0 impressions).
    fb.log_impression("rep1", "q", "v1", ["brave"], [mk_ranked("ephemeral.example"), mk_ranked("keep.example")])
    assert fb.log_click("rep1", 2, "https://keep.example/p") is True
    _assert_domain_parity(fb)
    # Replace position 1 (ephemeral -> moved1) and position 2 (keep [clicked] -> moved2).
    fb.log_impression("rep1", "q", "v1", ["brave"], [mk_ranked("moved1.example"), mk_ranked("moved2.example")])
    _assert_domain_parity(fb)
    # Ephemeral and keep should no longer appear in domain_report.
    domains_now = {r["domain"] for r in fb.domain_report(include_test=True)}
    assert "ephemeral.example" not in domains_now
    assert "keep.example" not in domains_now
    # Replace position 2 changing is_test from 0 to 1 while click has is_test=0.
    fb.log_impression("rep1", "q", "v1", ["brave"], [mk_ranked("moved1.example"), mk_ranked("moved2.example")], is_test=True)
    _assert_domain_parity(fb)

    # 3. _prune() reconciliation:
    #    - Expired impression with expired click (full domain expiration).
    #    - Expired impression with non-expired click.
    #    - Non-expired impression with expired click.
    fb.log_impression("old_all", "q", "v1", ["brave"], [mk_ranked("expired.example"), mk_ranked("hot.example")])
    assert fb.log_click("old_all", 1, "https://expired.example/p") is True
    assert fb.log_click("old_all", 2, "https://hot.example/p") is True
    fb.log_impression("fresh_imp_old_click", "q", "v1", ["brave"], [mk_ranked("hot.example")])
    assert fb.log_click("fresh_imp_old_click", 1, "https://hot.example/p") is True
    _assert_domain_parity(fb)

    old_ts = time.time() - (fb.RETENTION_DAYS + 5) * 86400
    with fb._conn() as conn:
        conn.execute("UPDATE impressions SET ts = ? WHERE impression_id = 'old_all'", (old_ts,))
        conn.execute("UPDATE clicks SET ts = ? WHERE impression_id = 'old_all' AND position = 1", (old_ts,))
        conn.execute("UPDATE clicks SET ts = ? WHERE impression_id = 'fresh_imp_old_click'", (old_ts,))
        fb._prune(conn)

    _assert_domain_parity(fb)
    domains_after_prune = {r["domain"] for r in fb.domain_report(include_test=True)}
    assert "expired.example" not in domains_after_prune


def _legacy_position_report(conn, fb, include_test: bool = False):
    flt = "" if include_test else "WHERE i.is_test = 0"
    q = f"""
        SELECT i.position,
               COUNT(*) AS impressions,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        {flt}
        GROUP BY i.position ORDER BY i.position
    """
    return [{"position": p, "impressions": n, "clicks": c,
             "ctr": (c / n) if n else 0.0,
             "exam": round(fb.examination_probability(p), 3)}
            for p, n, c in conn.execute(q)]


def _legacy_totals(conn, include_test: bool = False):
    flt = "" if include_test else "WHERE is_test = 0"
    impressions = conn.execute(f"SELECT COUNT(*) FROM impressions {flt}").fetchone()[0]
    clicks = conn.execute(f"SELECT COUNT(*) FROM clicks {flt}").fetchone()[0]
    sessions = conn.execute(f"SELECT COUNT(DISTINCT impression_id) FROM impressions {flt}").fetchone()[0]
    return {"impressions": impressions, "clicks": clicks, "pages": sessions}


def _legacy_zero_click_queries(conn, limit: int = 20, include_test: bool = False):
    flt = "" if include_test else "WHERE i.is_test = 0"
    q = f"""
        SELECT i.query,
               COUNT(DISTINCT i.impression_id) AS pages,
               MAX(i.ts) AS last_ts,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        {flt}
        GROUP BY i.query
        HAVING clicks = 0
        ORDER BY last_ts DESC
        LIMIT ?
    """
    rows = conn.execute(q, (max(1, min(100, limit)),)).fetchall()
    return [{"query": qry, "pages": int(pages), "last_ts": float(ts)}
            for qry, pages, ts, _ in rows]


def _assert_feedback_report_parity(fb, limit: int = 20):
    _assert_domain_parity(fb)
    with fb._conn() as conn:
        for include_test in (False, True):
            assert fb.position_report(include_test=include_test) == _legacy_position_report(
                conn, fb, include_test=include_test
            )
            assert fb.totals(include_test=include_test) == _legacy_totals(
                conn, include_test=include_test
            )
            got_zc = fb.zero_click_queries(limit=limit, include_test=include_test)
            exp_zc = _legacy_zero_click_queries(conn, limit=limit, include_test=include_test)
            assert [r["last_ts"] for r in got_zc] == [r["last_ts"] for r in exp_zc]
            assert sorted(got_zc, key=lambda r: (-r["last_ts"], r["query"])) == sorted(
                exp_zc, key=lambda r: (-r["last_ts"], r["query"])
            )


def test_feedback_report_rollups_backfill_on_upgrade(env):
    import sqlite3
    import time

    db_mod = _fresh("db")
    db_path = db_mod.db_path()
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE impressions (
            impression_id TEXT NOT NULL, ts REAL NOT NULL, query TEXT NOT NULL,
            ranker TEXT NOT NULL, engines TEXT NOT NULL, position INTEGER NOT NULL,
            url TEXT NOT NULL, domain TEXT NOT NULL, score REAL NOT NULL,
            features TEXT NOT NULL, is_test INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (impression_id, position)
        )""")
    conn.execute("""
        CREATE TABLE clicks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
            impression_id TEXT NOT NULL, position INTEGER NOT NULL,
            url TEXT NOT NULL, is_test INTEGER NOT NULL DEFAULT 0,
            UNIQUE (impression_id, position)
        )""")
    now = time.time()
    for i in range(4):
        ts = now - (10 - i)
        conn.execute(
            "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"leg{i}", ts, "clicked query", "v1", "brave", 1, "https://a.example/1", "a.example", 0.5, "{}", 0),
        )
        conn.execute(
            "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"leg{i}", ts, "clicked query", "v1", "brave", 2, "https://b.example/2", "b.example", 0.4, "{}", 0),
        )
        conn.execute(
            "INSERT INTO clicks (ts, impression_id, position, url, is_test) VALUES (?,?,?,?,?)",
            (ts, f"leg{i}", 2, "https://b.example/2", 0),
        )
    # Zero-click queries (prod and test) + mismatched is_test click + cross-is_test impression_id.
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("zc_prod_1", now - 5, "zero prod", "v1", "brave", 1, "https://a.example/z", "a.example", 0.5, "{}", 0),
    )
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("zc_prod_2", now - 2, "zero prod", "v1", "brave", 3, "https://c.example/z", "c.example", 0.3, "{}", 0),
    )
    conn.execute(
        "INSERT INTO clicks (ts, impression_id, position, url, is_test) VALUES (?,?,?,?,?)",
        (now - 2, "zc_prod_1", 1, "https://a.example/z", 1),  # mismatched is_test click
    )
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("cross_imp", now - 1, "cross query", "v1", "brave", 1, "https://a.example/c1", "a.example", 0.5, "{}", 0),
    )
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("cross_imp", now - 1, "cross query", "v1", "brave", 2, "https://b.example/c2", "b.example", 0.4, "{}", 1),
    )
    conn.execute(
        "INSERT INTO impressions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("test_only", now, "test zero", "v1", "brave", 1, "https://t.example/1", "t.example", 0.5, "{}", 1),
    )
    conn.commit()
    conn.close()

    db_mod.reset_init_cache()
    fb = _fresh("feedback")
    _assert_feedback_report_parity(fb)
    # Verify cross-is_test impression_id is not double-counted in totals(include_test=True).
    assert fb.totals(include_test=True)["pages"] == 8
    assert fb.totals(include_test=False)["pages"] == 7

    # Also verify clicks-only database backfills feedback_totals cleanly.
    with fb._conn() as conn:
        conn.execute("DELETE FROM impressions")
        conn.execute("DELETE FROM domain_stats")
        conn.execute("DELETE FROM position_stats")
        conn.execute("DELETE FROM feedback_totals")
        conn.execute("DELETE FROM query_stats")
    db_mod.reset_init_cache()
    fb = _fresh("feedback")
    _assert_feedback_report_parity(fb)
    assert fb.totals(include_test=False)["clicks"] == 4
    assert fb.totals(include_test=True)["clicks"] == 5


def test_feedback_report_rollups_incremental_replace_click_and_prune_parity(env):
    import time

    fb = _fresh("feedback")
    rk = _fresh("ranking")
    mg = _fresh("merge")

    def mk_ranked(domain: str, path: str = "/p"):
        h = mg.MergedHit(title=domain, url=f"https://{domain}{path}",
                         snippet="docs", engines=["brave"], best_rank=1, score=0.5)
        return rk.Ranked(hit=h, score=0.5, features=rk.Features())

    # 1. Normal inserts + clicks + duplicate click + mismatched is_test click.
    for i in range(4):
        iid = f"rinc{i}"
        fb.log_impression(iid, "clicked q", "v1", ["brave"], [mk_ranked("cold.example"), mk_ranked("hot.example")])
        assert fb.log_click(iid, 2, "https://hot.example/p") is True
        assert fb.log_click(iid, 2, "https://hot.example/p") is False  # duplicate
    fb.log_impression("rzc1", "zero q", "v1", ["brave"], [mk_ranked("cold.example")])
    # Mismatched is_test click: counts in totals(include_test=True), not position/query/domain reports.
    assert fb.log_click("rzc1", 1, "https://cold.example/p", is_test=True) is True
    fb.log_impression("rtest1", "test q", "v1", ["brave"], [mk_ranked("hot.example"), mk_ranked("test.example")], is_test=True)
    assert fb.log_click("rtest1", 1, "https://hot.example/p", is_test=True) is True
    _assert_feedback_report_parity(fb)

    # 2. INSERT OR REPLACE collisions + cross-is_test impression_id reuse:
    fb.log_impression("rrep1", "old query", "v1", ["brave"], [mk_ranked("ephemeral.example"), mk_ranked("keep.example")])
    assert fb.log_click("rrep1", 2, "https://keep.example/p") is True
    _assert_feedback_report_parity(fb)

    # Replace both positions with a different query and domains.
    fb.log_impression("rrep1", "new query", "v1", ["brave"], [mk_ranked("moved1.example"), mk_ranked("moved2.example")])
    _assert_feedback_report_parity(fb)

    # Partial replacement: replace only position 2 with is_test=True so rrep1 spans is_test=0 and is_test=1.
    fb.log_impression("rrep1", "new query", "v1", ["brave"], [mk_ranked("moved2.example")], start_position=2, is_test=True)
    _assert_feedback_report_parity(fb)

    # Append position 3 to rrep1 with is_test=False.
    fb.log_impression("rrep1", "new query", "v1", ["brave"], [mk_ranked("moved3.example")], start_position=3, is_test=False)
    _assert_feedback_report_parity(fb)

    # Replace all positions of rrep1 moving it entirely to is_test=True.
    fb.log_impression(
        "rrep1", "final query", "v1", ["brave"],
        [mk_ranked("moved1.example"), mk_ranked("moved2.example"), mk_ranked("moved3.example")],
        is_test=True,
    )
    _assert_feedback_report_parity(fb)

    # 3. _prune() reconciliation:
    #    - Newest impression for a query expires while an older impression remains (last_ts rollback).
    #    - Expired impression with expired click (full query & position expiration).
    #    - Fresh impression with expired click (query becomes zero-click again).
    fb.log_impression("q_older", "rolling ts", "v1", ["brave"], [mk_ranked("hot.example")])
    fb.log_impression("q_newer", "rolling ts", "v1", ["brave"], [mk_ranked("hot.example")])
    fb.log_impression("old_pos9", "expiring q", "v1", ["brave"], [mk_ranked("expired.example")], start_position=9)
    assert fb.log_click("old_pos9", 9, "https://expired.example/p") is True
    fb.log_impression("fresh_imp_exp_click", "reborn zero", "v1", ["brave"], [mk_ranked("hot.example")])
    assert fb.log_click("fresh_imp_exp_click", 1, "https://hot.example/p") is True
    _assert_feedback_report_parity(fb)

    now = time.time()
    old_ts = now - (fb.RETENTION_DAYS + 5) * 86400
    older_fresh_ts = now - 3600
    with fb._conn() as conn:
        conn.execute("UPDATE impressions SET ts = ? WHERE impression_id = 'q_older'", (older_fresh_ts,))
        conn.execute("UPDATE impressions SET ts = ? WHERE impression_id = 'q_newer'", (old_ts,))
        conn.execute("UPDATE impressions SET ts = ? WHERE impression_id = 'old_pos9'", (old_ts,))
        conn.execute("UPDATE clicks SET ts = ? WHERE impression_id = 'old_pos9'", (old_ts,))
        conn.execute("UPDATE clicks SET ts = ? WHERE impression_id = 'fresh_imp_exp_click'", (old_ts,))
        conn.execute("UPDATE clicks SET ts = ? WHERE impression_id = 'rzc1'", (old_ts,))
        fb._prune(conn)

    _assert_feedback_report_parity(fb)
    zc_queries = {r["query"]: r for r in fb.zero_click_queries(limit=50)}
    assert "reborn zero" in zc_queries
    assert "expiring q" not in zc_queries
    assert zc_queries["rolling ts"]["last_ts"] == older_fresh_ts
    assert all(r["position"] != 9 for r in fb.position_report(include_test=True))


def test_feedback_report_rollups_query_plans(env):
    fb = _fresh("feedback")
    with fb._conn() as conn:
        pos_prod = " ".join(
            row[3] for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT position, impressions, clicks "
                "FROM position_stats WHERE is_test = 0 AND impressions > 0 ORDER BY position"
            )
        )
        pos_all = " ".join(
            row[3] for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT position, SUM(impressions), SUM(clicks) "
                "FROM position_stats GROUP BY position HAVING SUM(impressions) > 0 ORDER BY position"
            )
        )
        tot_plan = " ".join(
            row[3] for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT impressions, clicks, pages "
                "FROM feedback_totals WHERE is_test = ?",
                (0,),
            )
        )
        zc_plan = " ".join(
            row[3] for row in conn.execute(
                "EXPLAIN QUERY PLAN SELECT query, pages, last_ts "
                "FROM query_stats WHERE is_test = ? AND clicks = 0 AND pages > 0 "
                "ORDER BY last_ts DESC LIMIT ?",
                (0, 20),
            )
        )
    for plan in (pos_prod, pos_all, tot_plan, zc_plan):
        assert "SCAN impressions" not in plan
        assert "SEARCH impressions" not in plan
        assert "SCAN clicks" not in plan
        assert "SEARCH clicks" not in plan
    assert "position_stats" in pos_prod
    assert "position_stats" in pos_all
    assert "feedback_totals" in tot_plan
    assert "idx_query_stats_zero_click" in zc_plan
    assert "TEMP B-TREE" not in zc_plan.upper()


def test_stats_feedback_queries_domain_report_once(env, monkeypatch):
    fb = _fresh("feedback")
    rk = _fresh("ranking")
    mg = _fresh("merge")

    h_fav = mg.MergedHit(title="Fav", url="https://fav.example/a",
                         snippet="python", engines=["brave"], best_rank=1, score=0.5)
    h_other = mg.MergedHit(title="Other", url="https://other.example/b",
                           snippet="python", engines=["brave"], best_rank=1, score=0.5)
    r_fav = rk.Ranked(hit=h_fav, score=0.5, features=rk.Features())
    r_other = rk.Ranked(hit=h_other, score=0.5, features=rk.Features())

    for i in range(6):
        iid = f"sf{i}"
        fb.log_impression(iid, "python", "v1", ["brave"], [r_other, r_fav])
        fb.log_click(iid, 2, h_fav.url)

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "bk"}

    calls = 0
    orig_domain_report = app_mod.feedback.domain_report

    def counted_domain_report(*args, **kwargs):
        nonlocal calls
        calls += 1
        return orig_domain_report(*args, **kwargs)

    monkeypatch.setattr(app_mod.feedback, "domain_report", counted_domain_report)

    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    client.cookies.set(app_mod.auth.COOKIE_NAME, login.cookies.get(app_mod.auth.COOKIE_NAME))

    resp = client.get("/stats/feedback")
    assert resp.status_code == 200
    assert calls == 1
    assert "fav.example" in resp.text
    assert "other.example" in resp.text
    aff = app_mod.feedback.domain_affinity()
    assert f"+{aff['fav.example']:.3f}" in resp.text or f"{aff['fav.example']:.3f}" in resp.text


def test_render_shared_helpers():
    import render
    from providers import BY_NAME

    # _top_header: brand markup, search form state, active nav link, and optional logout
    hdr = render._top_header("/stats", auth_enabled=False, q="rust", suggest=True)
    assert hdr.startswith('<header class="top"><div class="wrap inner">')
    assert hdr.endswith("</div></header>")
    assert render._BRAND in hdr
    assert 'value="rust"' in hdr
    assert 'data-suggest="1"' in hdr
    assert '<a class="on" aria-current="page" href="/stats">Engine stats</a>' in hdr
    assert "/logout" not in hdr

    hdr_auth = render._top_header("/preferences", auth_enabled=True, q="", suggest=False)
    assert '<a class="on" aria-current="page" href="/preferences">Preferences</a>' in hdr_auth
    assert '<a href="/logout">Log out</a>' in hdr_auth
    assert 'data-suggest="1"' not in hdr_auth

    # _provenance_labels: stable Spec order and unknown engine filtering
    specs = list(BY_NAME.values())[:3]
    engines = {s.name: s for s in specs}
    labels = render._provenance_labels([specs[2].name, "missing_engine", specs[0].name], engines)
    assert labels == [specs[0].label, specs[2].label]
    assert render._provenance_labels(["unknown_only"], engines) == []
    assert render._provenance_labels([], engines) == []

    # _search_url: parameter ordering, truthy filtering, mode-gating, and overrides
    url_web = render._search_url(
        "python", {"exa", "brave"}, "week", "moderate", 10, "web",
        page=2, capsule="indie", img_size="large", web_override=True, personalized=False,
    )
    assert url_web == (
        "/search?q=python&capsule=indie&page=2&engines=brave%2Cexa"
        "&time=week&ss=moderate&per=10&web=1&personalized=0"
    )

    # Falsy page is omitted; images mode includes tab & size and drops capsule
    url_img = render._search_url(
        "cats", {"brave"}, "any", "strict", 24, "images",
        page=None, capsule="indie", img_size="wide",
    )
    assert url_img == "/search?q=cats&tab=images&size=wide&engines=brave&time=any&ss=strict&per=24"

    # Overrides can replace values, drop keys with falsy values, and append extra params
    url_over = render._search_url(
        "cats", {"brave"}, "day", "moderate", 10, "web",
        page=0, capsule="indie", time="", engines="exa", nocache=1,
    )
    assert url_over == "/search?q=cats&capsule=indie&engines=exa&ss=moderate&per=10&nocache=1"


def test_search_filter_aria_pagination_and_inline_script():
    import re
    import shutil
    import subprocess
    import tempfile
    from types import SimpleNamespace
    import render
    from merge import MergedHit
    from providers import BY_NAME, EngineResult

    specs = [BY_NAME["brave"], BY_NAME["serper"]]
    caps = [
        SimpleNamespace(slug="docs", name="Docs", description="Official docs", time_range=""),
        SimpleNamespace(slug="news-cap", name="Fresh", description="Recent", time_range="week"),
    ]
    hits = [MergedHit(title=f"R{i}", url=f"https://ex.test/{i}", snippet="s",
                      engines=["brave"], score=1.0, best_rank=i) for i in range(10)]

    # Web tab with capsule, time, pagination, and Personalized active
    web_html = render.results_page(
        q="python", hits=hits, page=2, per=10, total_unique=30, elapsed=0.2,
        results=[EngineResult("brave", True, ms=120)],
        engines_on={"brave", "serper"}, all_engines=specs, time_range="week",
        ss="strict", capsule=caps[0], all_capsules=caps,
        web_override=True, user_rules={"ex.test": "raise"}, personalized=True,
    )
    # No mismatched aria-label on filter <summary> triggers, and space separates label/value
    fdd_summaries = re.findall(r'<details class="fdd[^"]*"><summary([^>]*)>(.*?)</summary>', web_html)
    assert len(fdd_summaries) == 4  # Capsule, Time, Engines, Order
    for attrs, inner in fdd_summaries:
        assert "aria-label=" not in attrs
        assert '</span> <span class="fdd-val">' in inner

    # Active capsule and time links expose aria-current="true" and aria-hidden checkmarks
    assert 'class="on" aria-current="true" href="/search?q=python&amp;capsule=docs' in web_html
    assert '<span>Docs</span><span aria-hidden="true">✓</span></a>' in web_html
    assert 'class="" href="/search?q=python&amp;engines=brave%2Cserper&amp;time=week' in web_html
    assert 'class="on" aria-current="true" href="/search?q=python&amp;capsule=docs&amp;engines=brave%2Cserper&amp;time=week' in web_html
    assert '<span>Past week</span><span aria-hidden="true">✓</span></a>' in web_html

    # Pagination active page has aria-current="page"
    assert '<span class="cur" aria-current="page">2</span>' in web_html

    # Personalized toggle is a GET form with button[aria-pressed] preserving query parameters
    assert '<a class="pers-toggle' not in web_html
    pers_m = re.search(r'<form class="pers-form" method="get" action="/search">(.*?)</form>', web_html)
    assert pers_m is not None
    pers_form = pers_m.group(1)
    assert '<button type="submit" class="pers-toggle on" aria-pressed="true"' in pers_form
    for name, val in [
        ("q", "python"),
        ("capsule", "docs"),
        ("engines", "brave,serper"),
        ("time", "week"),
        ("ss", "strict"),
        ("per", "10"),
        ("web", "1"),
        ("personalized", "0"),
    ]:
        assert f'<input type="hidden" name="{name}" value="{val}">' in pers_form

    # Personalized Off form omits personalized=0 so submitting re-enables personalization
    unpers_html = render.results_page(
        q="python", hits=hits, page=1, per=10, total_unique=10, elapsed=0.1,
        results=[EngineResult("brave", True, ms=100)],
        engines_on={"brave"}, all_engines=specs, time_range="any", ss="moderate",
        mode="images", img_size="wide", personalized=False,
    )
    img_summaries = re.findall(r'<details class="fdd[^"]*"><summary([^>]*)>(.*?)</summary>', unpers_html)
    assert len(img_summaries) == 3  # Time, Size, Engines
    for attrs, inner in img_summaries:
        assert "aria-label=" not in attrs
        assert '</span> <span class="fdd-val">' in inner
    assert '<span>Wide</span><span aria-hidden="true">✓</span></a>' in unpers_html
    assert 'class="on" aria-current="true" href="/search?q=python&amp;tab=images&amp;size=wide' in unpers_html

    unpers_m = re.search(r'<form class="pers-form" method="get" action="/search">(.*?)</form>', unpers_html)
    assert unpers_m is not None
    unpers_form = unpers_m.group(1)
    assert '<button type="submit" class="pers-toggle is-off" aria-pressed="false"' in unpers_form
    assert 'name="tab" value="images"' in unpers_form
    assert 'name="size" value="wide"' in unpers_form
    assert 'name="personalized"' not in unpers_form

    # Static app script is linked with defer, keeps literal newlines, and returns focus on Escape
    assert f'<script src="{render.APP_JS_URL}" defer></script>' in web_html
    assert r"paras.join('\n\n')" in render.APP_JS
    assert "d.contains(active)" in render.APP_JS
    if shutil.which("node"):
        for idx, script in enumerate((render.AUTOSUGGEST_JS, render.APP_JS)):
            with tempfile.NamedTemporaryFile("w", suffix=f"_{idx}.js", delete=True) as f:
                f.write(script)
                f.flush()
                proc = subprocess.run(["node", "--check", f.name], capture_output=True, text=True)
                assert proc.returncode == 0, f"script[{idx}] failed node --check: {proc.stderr}"


def test_serp_keyboard_navigation_and_help_overlay(env):
    from merge import MergedHit
    from providers import BY_NAME

    render = _fresh("render")
    hits = [
        MergedHit(title="First Result", url="https://first.example/a",
                  snippet="Alpha snippet", engines=["brave"], score=1.0, best_rank=1),
        MergedHit(title="Second Result", url="https://second.example/b",
                  snippet="Beta snippet", engines=["exa"], score=0.9, best_rank=2),
    ]
    html = render.results_page(
        q="android browser", hits=hits, page=1, per=10, total_unique=2, elapsed=0.05,
        results=[], engines_on={"brave", "exa"},
        all_engines=[BY_NAME["brave"], BY_NAME["exa"]],
        time_range="any", ss="moderate", mode="web", new_tab=True,
    )

    # Highlight styles for both web and image result cards (served from static CSS)
    assert f'<link rel="stylesheet" href="{render.CSS_URL}">' in html
    assert f'<script src="{render.APP_JS_URL}" defer></script>' in html
    assert "article.res.kb-active{" in render.CSS
    assert "figure.ires.kb-active{" in render.CSS
    assert ".kb-help{" in render.CSS
    assert ".kb-help[hidden]{display:none}" in render.CSS

    # Shared editable-element guard and modifier key guard (served from static APP_JS)
    assert "const isEditable = (el) =>" in render.APP_JS
    assert "tag === 'INPUT'" in render.APP_JS
    assert "tag === 'TEXTAREA'" in render.APP_JS
    assert "tag === 'SELECT'" in render.APP_JS
    assert "el.isContentEditable" in render.APP_JS
    assert "if (e.ctrlKey || e.metaKey || e.altKey) return;" in render.APP_JS

    # SERP navigation, opening, click beacon, new_tab support, and scrolling
    assert "article.res, figure.ires" in render.APP_JS
    assert "e.key === 'j' || e.key === 'ArrowDown' || e.key === 'k' || e.key === 'ArrowUp'" in render.APP_JS
    assert "scrollIntoView({block: 'nearest'})" in render.APP_JS
    assert "e.key === 'Enter' || e.key === 't' || e.key === 'o'" in render.APP_JS
    assert "sendClick(cur);" in render.APP_JS
    assert "e.shiftKey || cur.target === '_blank'" in render.APP_JS
    assert "window.open(cur.href, '_blank', 'noopener')" in render.APP_JS
    assert "card.querySelector('h2 a') || card.querySelector('.ititle')" in render.APP_JS
    assert 'target="_blank"' in html

    # Help overlay markup (hidden by default for zero-JS baseline)
    assert '<aside id="kb-help" class="kb-help" role="dialog" aria-label="Keyboard shortcuts" hidden>' in html
    assert '<kbd class="kbd">j</kbd>' in html
    assert '<kbd class="kbd">k</kbd>' in html
    assert '<kbd class="kbd">Enter</kbd>' in html
    assert '<kbd class="kbd">Shift</kbd>' in html
    assert '<kbd class="kbd">t</kbd>' in html
    assert '<kbd class="kbd">?</kbd>' in html
    assert '<kbd class="kbd">Esc</kbd>' in html
    assert "Press Esc to close" in html


def test_settings_delete_buttons_use_data_confirm_without_inline_onclick(env, monkeypatch):
    from html.parser import HTMLParser
    import hmac

    class _ButtonCollector(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.buttons = []
            self._cur = None

        def handle_starttag(self, tag, attrs):
            if tag == "button":
                self._cur = {"attrs": dict(attrs), "text": ""}

        def handle_data(self, data):
            if self._cur is not None:
                self._cur["text"] += data

        def handle_endtag(self, tag):
            if tag == "button" and self._cur is not None:
                self._cur["text"] = self._cur["text"].strip()
                self.buttons.append(self._cur)
                self._cur = None

    def _parse_buttons(html_text: str) -> list[dict]:
        p = _ButtonCollector()
        p.feed(html_text)
        return p.buttons

    monkeypatch.setenv("TRIVET_SECRET_KEY", "test-secret-key-for-confirm")
    _fresh("secrets_store")
    _fresh("capsules")
    _fresh("bangs")
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)

    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    assert login.status_code == 303
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    assert sess_cookie
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    # 1. Capsules: single-quote JS breakout payload and quotes/backslashes/angle brackets.
    marker_name = "Canary');//canary"
    special_name = 'Edge "quote" \\ <script> & \'end\''
    for name, slug in ((marker_name, "canary-cap"), (special_name, "special-cap")):
        res = client.post(
            "/settings/capsules",
            data={
                "csrf": csrf,
                "action": "save",
                "name": name,
                "slug": slug,
                "keywords": "example",
            },
            follow_redirects=False,
        )
        assert res.status_code == 303 and "saved=" in res.headers["location"]

    caps_resp = client.get("/settings/capsules")
    assert caps_resp.status_code == 200
    assert f'<script src="{app_mod.render.APP_JS_URL}" defer></script>' in caps_resp.text
    assert "button[data-confirm]" in client.get(app_mod.render.APP_JS_URL).text
    cap_buttons = _parse_buttons(caps_resp.text)
    delete_buttons = [b for b in cap_buttons if b["text"] == "Delete"]
    assert len(delete_buttons) == 2
    for btn in cap_buttons:
        assert "onclick" not in btn["attrs"]
    confirm_msgs = {b["attrs"].get("data-confirm") for b in delete_buttons}
    assert f"Delete capsule {marker_name}?" in confirm_msgs
    assert f"Delete capsule {special_name}?" in confirm_msgs

    # 2. Bangs: custom bang delete button uses data-confirm with no onclick.
    bang_res = client.post(
        "/settings/bangs",
        data={
            "csrf": csrf,
            "action": "save",
            "trigger": "mytest",
            "name": "My Test",
            "template": "https://example.com/?q={{{s}}}",
        },
        follow_redirects=False,
    )
    assert bang_res.status_code == 303 and "saved=" in bang_res.headers["location"]
    bangs_resp = client.get("/settings/bangs")
    assert bangs_resp.status_code == 200
    bang_buttons = _parse_buttons(bangs_resp.text)
    for btn in bang_buttons:
        assert "onclick" not in btn["attrs"]
    bang_del = [b for b in bang_buttons if b["text"] == "Delete"]
    assert len(bang_del) == 1
    assert bang_del[0]["attrs"].get("data-confirm") == "Delete custom bang !mytest?"

    # 3. Keys: stored key Remove button uses data-confirm with no onclick.
    key_res = client.post(
        "/settings/keys",
        data={
            "csrf": csrf,
            "action": "save",
            "key": "BRAVE_API_KEY",
            "value": "test-brave-secret-1234",
        },
        follow_redirects=False,
    )
    assert key_res.status_code == 303
    keys_resp = client.get("/settings/keys")
    assert keys_resp.status_code == 200
    key_buttons = _parse_buttons(keys_resp.text)
    for btn in key_buttons:
        assert "onclick" not in btn["attrs"]
    remove_btns = [b for b in key_buttons if b["text"] == "Remove"]
    assert len(remove_btns) >= 1
    assert remove_btns[0]["attrs"].get("data-confirm") == (
        "Remove this key? The engine stops working until a new one is saved."
    )


def test_unified_focus_visible_tokens_and_no_outline_suppression(env, monkeypatch):
    import base64
    import pathlib
    import re
    from providers import BY_NAME, EngineResult, Hit

    render_src = (pathlib.Path(__file__).resolve().parent.parent / "render.py").read_text()
    assert not re.search(r"outline\s*:\s*(none|0)\b", render_src, re.IGNORECASE)

    render_mod = _fresh("render")
    assert "--focus-ring:var(--accent)" in render_mod.CSS
    assert "--focus-width:2px" in render_mod.CSS
    assert "--focus-offset:2px" in render_mod.CSS
    assert "outline:var(--focus-width) solid var(--focus-ring);outline-offset:var(--focus-offset)" in render_mod.CSS
    assert "@media (forced-colors: active)" in render_mod.CSS
    assert "outline:2px solid Highlight;outline-offset:2px" in render_mod.CSS
    assert ".filters a:focus-visible{outline-offset:1px}" in render_mod.CSS

    app_mod = _fresh("app")
    app_mod.ENGINES = [BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b"}

    async def fake_run(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        return EngineResult("brave", ok=True, ms=20, hits=[
            Hit("Example", "https://example.com/a", "example snippet", "brave", 1),
        ])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    css_resp = client.get(render_mod.CSS_URL)
    assert css_resp.status_code == 200
    assert "--focus-ring:var(--accent)" in css_resp.text
    assert not re.search(r"outline\s*:\s*(none|0)\b", css_resp.text, re.IGNORECASE)
    for path in ("/", "/search?q=example&engines=brave", "/login", "/preferences", "/settings/keys", "/about"):
        resp = client.get(path, headers=hdrs)
        assert resp.status_code == 200, path
        assert not re.search(r"outline\s*:\s*(none|0)\b", resp.text, re.IGNORECASE), path
        assert f'<link rel="stylesheet" href="{render_mod.CSS_URL}">' in resp.text, path


def test_page_shell_landmarks_skip_links_and_headings(env):
    import re
    from merge import MergedHit
    from providers import BY_NAME, EngineResult

    rd = _fresh("render")
    ranking = _fresh("ranking")
    specs = [BY_NAME["brave"], BY_NAME["serper"]]
    hit = MergedHit(title="Rust docs", url="https://doc.rust-lang.org/",
                    snippet="The Rust Programming Language",
                    engines=["brave"], score=1.0, best_rank=1)

    pages = {
        "home": rd.home(specs, {"brave"}),
        "results_page": rd.results_page(
            q="rust", hits=[hit], page=1, per=10, total_unique=1, elapsed=0.1,
            results=[EngineResult("brave", True, ms=120)],
            engines_on={"brave"}, all_engines=specs, time_range="any", ss="moderate",
        ),
        "rate_limited": rd.rate_limited(),
        "login": rd.login(),
        "stats_page": rd.stats_page([], 24),
        "feedback_page": rd.feedback_page(
            {"pages": 0, "impressions": 0, "clicks": 0}, [], [], [], {}, [],
        ),
        "rank_debug": rd.rank_debug("rust", [], [], ranking.load_config(), False),
        "preferences": rd.preferences(specs, {"brave"}, "", "moderate", 10),
        "keys_page": rd.keys_page(specs, {}, True, "tok"),
        "domains_page": rd.domains_page([], "tok"),
        "capsules_page": rd.capsules_page([], None, "tok"),
        "bangs_page": rd.bangs_page([], 100, None, "tok"),
        "about": rd.about(specs),
    }

    skip_link = '<a class="skip-link" href="#main">Skip to main content</a>'
    header_pages = {
        "results_page", "stats_page", "feedback_page", "rank_debug",
        "preferences", "keys_page", "domains_page", "capsules_page",
        "bangs_page", "about",
    }
    footer_pages = {"home", "results_page"}

    assert ".skip-link" in rd.CSS and ".sr-only" in rd.CSS
    assert "main:focus-visible{" in rd.CSS

    for name, html in pages.items():
        body_start = html.index("<body")
        body_html = html[body_start:]

        # Skip link is first focusable element inside <body> before <header> and <main>.
        assert skip_link in body_html, f"{name} missing skip link"
        skip_pos = body_html.index(skip_link)
        main_matches = re.findall(r'<main\b[^>]*>', body_html)
        assert len(main_matches) == 1, f"{name} expected 1 <main>, got {len(main_matches)}"
        main_tag = main_matches[0]
        assert 'id="main"' in main_tag and 'class="wrap"' in main_tag and 'tabindex="-1"' in main_tag, (
            f"{name} malformed <main>: {main_tag}"
        )
        main_pos = body_html.index(main_tag)
        main_end = body_html.index("</main>")
        assert skip_pos < main_pos, f"{name} skip link must precede <main>"

        if name == "rank_debug":
            assert 'max-width:1220px' in main_tag

        # Header + primary nav outside <main>.
        if name in header_pages:
            assert '<header class="top' in body_html, f"{name} missing <header>"
            assert '<nav class="nav" aria-label="Primary">' in body_html, f"{name} missing primary nav"
            header_pos = body_html.index('<header class="top')
            header_end = body_html.index("</header>")
            assert skip_pos < header_pos < header_end < main_pos, f"{name} header/main order wrong"

        # Footer as top-level sibling after </main> wrapped in .wrap.
        if name in footer_pages:
            footer_pos = body_html.index("<footer")
            assert footer_pos > main_end, f"{name} <footer> must be outside </main>"
            assert '<div class="wrap"><footer' in body_html[main_end:], f"{name} footer must be wrapped in .wrap"
        else:
            assert "<footer" not in body_html

        # Exactly one <h1> per page inside <main>, and no heading skipped before first <h2>.
        h1_matches = re.findall(r"<h1\b[^>]*>.*?</h1>", body_html, flags=re.S)
        assert len(h1_matches) == 1, f"{name} expected 1 <h1>, got {len(h1_matches)}"
        h1_pos = body_html.index("<h1")
        assert main_pos < h1_pos < main_end, f"{name} <h1> must be inside <main>"
        if "<h2" in body_html:
            assert h1_pos < body_html.index("<h2"), f"{name} <h1> must precede <h2>"

    assert '<h1 class="sr-only">Trivet search</h1>' in pages["home"]
    assert '<h1 class="sr-only">Search results for rust</h1>' in pages["results_page"]
    assert '<h1 class="tag">Too many searches. Wait a minute and try again.</h1>' in pages["rate_limited"]
    assert '<h1 class="tag">Sign in to search.</h1>' in pages["login"]

    empty_q_html = rd.results_page(
        q="", hits=[], page=1, per=10, total_unique=0, elapsed=0.05,
        results=[], engines_on={"brave"}, all_engines=specs, time_range="any", ss="moderate",
    )
    assert '<h1 class="sr-only">Search results</h1>' in empty_q_html


def test_loopback_keys_csrf_save_test_delete_and_error_states(env, monkeypatch):
    import re

    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    prov = _fresh("providers")
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)

    # 1. GET /settings/keys issues HttpOnly SameSite=Lax tv_csrf cookie on loopback.
    kpage = client.get("/settings/keys")
    assert kpage.status_code == 200
    assert "tv_csrf" in client.cookies
    set_cookie_hdr = kpage.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_hdr and "samesite=lax" in set_cookie_hdr
    csrf = re.search(r'name="csrf" value="([^"]+)"', kpage.text).group(1)
    assert csrf

    def _row_form(html: str, key_name: str) -> str:
        m = re.search(
            r'<form class="krow"[^>]*>(?:(?!</form>).)*?value="' + re.escape(key_name) + r'".*?</form>',
            html,
            re.S,
        )
        assert m, f"missing row form for {key_name}"
        return m.group(0)

    # Before saving any key, non-optional unset engines (Valyu) have no Test button,
    # while optional Firecrawl does have a Test button.
    valyu_form = _row_form(kpage.text, "VALYU_API_KEY")
    assert 'value="test"' not in valyu_form
    fc_form = _row_form(kpage.text, "FIRECRAWL_API_KEY")
    assert 'value="test"' in fc_form

    # 2. Save a key on unauthenticated loopback and verify stored badge + Test/Remove buttons.
    saved = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "EXA_API_KEY", "action": "save", "value": "exa-secret-7958"},
        follow_redirects=False,
    )
    assert saved.status_code == 303 and "saved=EXA_API_KEY" in saved.headers["location"]
    after_save = client.get(saved.headers["location"])
    assert 'class="ok-msg"' in after_save.text
    exa_form = _row_form(after_save.text, "EXA_API_KEY")
    assert "Saved ···7958" in exa_form
    assert '<span class="ktag">stored</span>' in exa_form
    assert 'value="test"' in exa_form
    assert 'value="delete"' in exa_form

    # 3. Live Test action: OK, HTTP 401, HTTP 429, and timeout without mutating stored key.
    async def probe_ok(cli, spec, query, limit, env_d, timeout, opts, mode="web", bypass_breaker=False):
        return app_mod.EngineResult(spec.name, ok=True, ms=240,
                                    hits=[prov.Hit("T", "https://t.example", "s", spec.name, 1)])

    monkeypatch.setattr(app_mod, "run_engine", probe_ok)
    ok_res = client.post("/settings/keys", data={"csrf": csrf, "key": "EXA_API_KEY", "action": "test"},
                         follow_redirects=False)
    assert ok_res.status_code == 303 and "tested=" in ok_res.headers["location"]
    ok_page = client.get(ok_res.headers["location"])
    assert 'class="ok-msg"' in ok_page.text and "240ms" in ok_page.text

    for err_code, expected_text in (
        ("HTTP 401", "Exa test failed: HTTP 401 — check API key."),
        ("HTTP 429", "Exa test failed: HTTP 429 — rate limited"),
        ("timeout", "Exa test failed: timed out"),
    ):
        async def probe_fail(cli, spec, query, limit, env_d, timeout, opts, mode="web",
                             bypass_breaker=False, _err=err_code):
            return app_mod.EngineResult(spec.name, ok=False, ms=120, error=_err)

        monkeypatch.setattr(app_mod, "run_engine", probe_fail)
        fail_res = client.post("/settings/keys", data={"csrf": csrf, "key": "EXA_API_KEY", "action": "test"},
                               follow_redirects=False)
        assert fail_res.status_code == 303 and "error=" in fail_res.headers["location"]
        fail_page = client.get(fail_res.headers["location"])
        assert 'class="err-msg"' in fail_page.text
        assert expected_text in fail_page.text
        # Stored key must remain untouched after failed live tests.
        assert app_mod.secrets_store.load().get("EXA_API_KEY") == "exa-secret-7958"

    # 4. Delete stored key uses ?removed= and .rm-msg banner.
    deleted = client.post("/settings/keys", data={"csrf": csrf, "key": "EXA_API_KEY", "action": "delete"},
                          follow_redirects=False)
    assert deleted.status_code == 303 and "removed=EXA_API_KEY" in deleted.headers["location"]
    del_page = client.get(deleted.headers["location"])
    assert 'class="rm-msg"' in del_page.text
    assert "Removed EXA_API_KEY from saved keys." in del_page.text
    assert "EXA_API_KEY" not in app_mod.secrets_store.load()

    # 5. Env-overrides-stored edge case: env badge is active, removing stored copy leaves env active.
    client.post("/settings/keys",
                data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "save", "value": "brv-stored-1111"},
                follow_redirects=False)
    env.setenv("BRAVE_API_KEY", "brv-env-9876")
    app_mod._reload_engines()
    meta = prov.key_metadata()
    assert meta["BRAVE_API_KEY"]["source"] == "env"
    assert meta["BRAVE_API_KEY"]["last4"] == "9876"
    assert meta["BRAVE_API_KEY"]["stored"] is True
    assert "brv-env-9876" not in str(meta)

    ov_page = client.get("/settings/keys")
    brave_form = _row_form(ov_page.text, "BRAVE_API_KEY")
    assert '<span class="ktag">env</span>' in brave_form
    assert "overrides stored key" in brave_form
    assert "environment key will remain active" in brave_form

    rm_ov = client.post("/settings/keys", data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "delete"},
                        follow_redirects=False)
    rm_ov_page = client.get(rm_ov.headers["location"])
    assert 'class="rm-msg"' in rm_ov_page.text
    assert "The environment variable key remains active." in rm_ov_page.text
    brave_after = _row_form(rm_ov_page.text, "BRAVE_API_KEY")
    assert '<span class="ktag">env</span>' in brave_after
    assert 'value="delete"' not in brave_after
    assert 'value="test"' in brave_after


def test_authenticated_csrf_and_non_loopback_rejection(env):
    import re

    # 1. Authenticated session CSRF check: bad token rejected with .err-msg, valid token succeeds.
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)
    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess)

    kpage = client.get("/settings/keys")
    csrf = re.search(r'name="csrf" value="([^"]+)"', kpage.text).group(1)

    bad = client.post(
        "/settings/keys",
        data={"csrf": "wrong-token", "key": "BRAVE_API_KEY", "action": "save", "value": "brv-12345678"},
        follow_redirects=False,
    )
    assert bad.status_code == 303 and "Bad%20or%20expired" in bad.headers["location"]
    bad_page = client.get(bad.headers["location"])
    assert 'class="err-msg"' in bad_page.text

    good = client.post(
        "/settings/keys",
        data={"csrf": csrf, "key": "BRAVE_API_KEY", "action": "save", "value": "brv-12345678"},
        follow_redirects=False,
    )
    assert good.status_code == 303 and "saved=BRAVE_API_KEY" in good.headers["location"]

    # 2. Non-loopback unauthenticated POST is rejected with .err-msg.
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "0.0.0.0")
    pub_app = _fresh("app")
    pub_client = _SyncASGIClient(pub_app.app)
    rej = pub_client.post(
        "/settings/keys",
        data={"csrf": "anything", "key": "BRAVE_API_KEY", "action": "save", "value": "brv-12345678"},
        follow_redirects=False,
    )
    assert rej.status_code == 303 and "require%20authentication" in rej.headers["location"]
    rej_page = pub_client.get(rej.headers["location"])
    assert 'class="err-msg"' in rej_page.text
    assert "Key changes require authentication." in rej_page.text


def test_zero_key_onboarding_helper_home_and_preferences(env):
    env.delenv("TRIVET_USER")
    env.delenv("TRIVET_PASS")
    env.setenv("TRIVET_BIND_HOST", "127.0.0.1")
    prov = _fresh("providers")

    # Firecrawl is key_optional, so available({}) is non-empty, but has_configured_keys({}) is False.
    assert [s.name for s in prov.available({})] == ["firecrawl"]
    assert prov.has_configured_keys({}) is False
    assert prov.has_configured_keys({"FIRECRAWL_API_KEY": "fc-12345678"}) is False
    assert prov.has_configured_keys({"BRAVE_API_KEY": "brv-12345678"}) is True

    app_mod = _fresh("app")
    app_mod.ENV = {}
    app_mod.ENGINES = prov.available({})
    client = _SyncASGIClient(app_mod.app)

    home_r = client.get("/")
    assert home_r.status_code == 200
    assert 'href="/settings/keys"' in home_r.text
    assert "setup-banner" in home_r.text

    prefs_r = client.get("/preferences")
    assert prefs_r.status_code == 200
    assert "Start here: ." not in prefs_r.text
    assert "No recommended fast engines have API keys yet." in prefs_r.text
    assert 'href="/settings/keys"' in prefs_r.text


def test_static_hashed_assets_caching_csp_and_layout(env, monkeypatch):
    import base64
    from providers import BY_NAME, EngineResult, Hit

    rd = _fresh("render")
    app_mod = _fresh("app")
    app_mod.ENGINES = [BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b"}

    async def fake_run(cli, spec, query, limit, env_map, timeout, opts, mode="web"):
        return EngineResult("brave", ok=True, ms=15, hits=[
            Hit("Result One", "https://example.org/one", "python snippet", "brave", 1),
        ])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    client = _SyncASGIClient(app_mod.app)

    # 1. Unauthenticated access to hashed static assets works when TRIVET_USER/TRIVET_PASS are set.
    expected_assets = [
        (rd.CSS_URL, "text/css; charset=utf-8", rd.CSS, f'"{rd.CSS_HASH}"'),
        (rd.AUTOSUGGEST_JS_URL, "text/javascript; charset=utf-8", rd.AUTOSUGGEST_JS, f'"{rd.AUTOSUGGEST_JS_HASH}"'),
        (rd.APP_JS_URL, "text/javascript; charset=utf-8", rd.APP_JS, f'"{rd.APP_JS_HASH}"'),
    ]
    for url, ctype, content, etag in expected_assets:
        resp = client.get(url)
        assert resp.status_code == 200
        assert resp.headers["content-type"] == ctype
        assert resp.headers["cache-control"] == "public, max-age=31536000, immutable"
        assert resp.headers["etag"] == etag
        assert resp.text == content

        # Conditional GET with exact, weak, and multi-tag If-None-Match returns 304 + empty body.
        for inm in (etag, f"W/{etag}", f'"other", {etag}'):
            r304 = client.get(url, headers={"If-None-Match": inm})
            assert r304.status_code == 304
            assert r304.content == b""
            assert r304.headers["etag"] == etag
            assert r304.headers["cache-control"] == "public, max-age=31536000, immutable"

        # Mismatched If-None-Match returns 200.
        r200 = client.get(url, headers={"If-None-Match": '"stale"'})
        assert r200.status_code == 200

    # 2. Unknown names, mismatched hashes, and traversal paths under /static/ return 404.
    for bad_path in ("/static/app.css", "/static/app.000000000000.css", "/static/app.py", "/static/..%2Fapp.py"):
        assert client.get(bad_path).status_code == 404

    # 3. Unauthenticated /login loads CSS link, includes login extra_css, omits both JS files, and has updated CSP.
    r_login = client.get("/login")
    assert r_login.status_code == 200
    csp = r_login.headers["content-security-policy"]
    assert "style-src 'self' 'unsafe-inline'" in csp
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert r_login.headers["x-content-type-options"] == "nosniff"
    assert r_login.headers["referrer-policy"] == "no-referrer"
    assert r_login.headers["x-frame-options"] == "DENY"
    assert f'<link rel="stylesheet" href="{rd.CSS_URL}">' in r_login.text
    assert ".login .sb{" in r_login.text
    assert rd.AUTOSUGGEST_JS_URL not in r_login.text
    assert rd.APP_JS_URL not in r_login.text
    assert rd.CSS not in r_login.text
    assert rd.APP_JS not in r_login.text

    # 4. Authenticated HTML pages link hashed CSS, do not inline CSS/JS, and respect suggest flag.
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}
    for path in ("/", "/search?q=python&engines=brave", "/preferences", "/stats"):
        resp = client.get(path, headers=hdrs)
        assert resp.status_code == 200
        assert f'<link rel="stylesheet" href="{rd.CSS_URL}">' in resp.text
        assert rd.CSS not in resp.text
        assert rd.AUTOSUGGEST_JS not in resp.text
        assert rd.APP_JS not in resp.text
        assert f'<script src="{rd.APP_JS_URL}" defer></script>' in resp.text

    # Regression guard: / stays compact (does not inline 56 KB of static assets) and omits autosuggest when disabled.
    r_home = client.get("/", headers={**hdrs, "Cookie": "tv_suggest=0"})
    assert r_home.status_code == 200
    assert len(r_home.content) < 10_000
    assert rd.AUTOSUGGEST_JS_URL not in r_home.text
    assert f'<script src="{rd.APP_JS_URL}" defer></script>' in r_home.text

    # Suggest enabled includes autosuggest script; rate_limited omits both scripts.
    home_suggest = rd.home([BY_NAME["brave"]], [BY_NAME["brave"]], suggest=True)
    assert f'<script src="{rd.AUTOSUGGEST_JS_URL}" defer></script>' in home_suggest
    assert f'<script src="{rd.APP_JS_URL}" defer></script>' in home_suggest
    rl_html = rd.rate_limited()
    assert f'<link rel="stylesheet" href="{rd.CSS_URL}">' in rl_html
    assert rd.AUTOSUGGEST_JS_URL not in rl_html
    assert rd.APP_JS_URL not in rl_html
    assert "<style>" not in rl_html

    # 5. All nine secondary page renderers emit page-specific extra_css via <style>...</style>.
    secondary_pages = [
        (rd.login(), ".login .sb{"),
        (rd.stats_page([], 24), ".qbar{"),
        (rd.feedback_page({}, [], [], [], {}, []), ".expbtn{"),
        (rd.rank_debug("q", [], [], _fresh("ranking").load_config(), False), ".evalbox{"),
        (rd.preferences([BY_NAME["brave"]], {"brave"}, "", "moderate", 10), ".prefs select{"),
        (rd.keys_page([BY_NAME["brave"]], {}, True, "tok"), ".krow{"),
        (rd.domains_page([], "tok"), ".dadd{"),
        (rd.capsules_page([], None, "tok"), ".cgrid{"),
        (rd.bangs_page([], 0, None, "tok"), ".cfield{"),
    ]
    for html_out, marker in secondary_pages:
        assert f'<link rel="stylesheet" href="{rd.CSS_URL}">' in html_out
        assert "<style>" in html_out and "</style>" in html_out
        assert marker in html_out
        assert rd.CSS not in html_out


def test_stats_summary_latest_health_and_monthly_edge_cases(env, monkeypatch):
    import sqlite3
    from datetime import datetime, timezone

    monkeypatch.setenv("TRIVET_QUOTAS", '{"brave": 4, "valyu": 10}')
    st = _fresh("stats")
    fixed_now = datetime(2027, 1, 20, 12, 0, 0, tzinfo=timezone.utc)
    fixed_ts = fixed_now.timestamp()
    monkeypatch.setattr(st.time, "time", lambda: fixed_ts)

    # Empty windows return empty results cleanly.
    assert st.summary(24) == []
    assert st.latest_health(24) == {}
    empty_monthly = st.monthly_summary(now=fixed_now)
    assert empty_monthly == {
        "month": "January 2027",
        "total_calls": 0,
        "total_est_cost_usd": 0.0,
        "engines": [],
    }

    # Direct _percentile helper remains intact for direct callers.
    assert st._percentile([], 50) == 0
    assert st._percentile([400, 100, 300, 200], 50) == 300
    assert st._percentile([400, 100, 300, 200], 95) == 400

    # Seed rows covering:
    # - prior-month row (excluded from monthly_summary and 24h summary)
    # - unknown kind folded into "web"
    # - negative cost_usd (sets reported_cost=True, falls back to estimate when ok=1, 0.0 when ok=0)
    # - positive cost_usd on ok=0 (overrides ok=0 in cost estimation)
    # - failed calls with non-empty error followed by failed calls with None / "" error
    # - all-failed engine (p50/p95/mean/max == 0, success == 0.0)
    prev_month_ts = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
    rows = [
        # Older than current month and 24h window -> excluded from both.
        (prev_month_ts, "brave", 50, 1, None, None, "web"),
        # brave: 5 rows in Jan 2027, 4 in 24h window (3 ok, 2 fails; later fail has empty/None error).
        (fixed_ts - 7200, "brave", 300, 1, None, None, "web"),
        (fixed_ts - 3600, "brave", 100, 1, None, -0.05, "mystery_kind"),
        (fixed_ts - 1800, "brave", 500, 0, "HTTP 502", None, "news"),
        (fixed_ts - 900, "brave", 200, 1, None, None, "suggest"),
        (fixed_ts - 600, "brave", 400, 0, "", None, "web"),
        # Earlier in same month, outside 24h window -> counted in monthly, excluded from 24h summary.
        (fixed_ts - 48 * 3600, "brave", 999, 0, None, -0.02, "images"),
        (fixed_ts - 72 * 3600, "brave", 320, 1, None, None, "videos"),
        # valyu: positive reported cost on failed call (ok=0) overrides ok=0; zero cost on ok=1.
        (fixed_ts - 3000, "valyu", 800, 0, "HTTP 429", 0.0123, "web"),
        (fixed_ts - 2000, "valyu", 250, 1, None, 0.0, "answer"),
        # exa: all failed in 24h window, second failure has None error -> preserves first error.
        (fixed_ts - 1500, "exa", 600, 0, "timeout", None, "web"),
        (fixed_ts - 1000, "exa", 700, 0, None, None, "web"),
    ]
    with st._conn() as conn:
        conn.executemany(
            "INSERT INTO engine_timings (ts, engine, ms, ok, error, cost_usd, kind) "
            "VALUES (?,?,?,?,?,?,?)",
            rows,
        )

    # Verify summary(24) and latest_health(24).
    summ = st.summary(24)
    assert [r["engine"] for r in summ] == ["brave", "exa", "valyu"]
    assert st.latest_health(24) == {r["engine"]: r for r in summ}

    by_sum = {r["engine"]: r for r in summ}
    assert by_sum["brave"] == {
        "engine": "brave",
        "samples": 5,
        "fails": 2,
        "last_error": "HTTP 502",
        "p50": 200,
        "p95": 300,
        "mean": 200,
        "max": 300,
        "success": 60.0,
    }
    assert by_sum["valyu"] == {
        "engine": "valyu",
        "samples": 2,
        "fails": 1,
        "last_error": "HTTP 429",
        "p50": 250,
        "p95": 250,
        "mean": 250,
        "max": 250,
        "success": 50.0,
    }
    assert by_sum["exa"] == {
        "engine": "exa",
        "samples": 2,
        "fails": 2,
        "last_error": "timeout",
        "p50": 0,
        "p95": 0,
        "mean": 0,
        "max": 0,
        "success": 0.0,
    }

    # Verify monthly_summary() parity across all edge cases.
    monthly = st.monthly_summary(now=fixed_now)
    assert monthly["month"] == "January 2027"
    assert monthly["total_calls"] == 11
    assert [r["engine"] for r in monthly["engines"]] == ["brave", "exa", "valyu"]

    by_m = {r["engine"]: r for r in monthly["engines"]}
    # brave: 2 web + 1 mystery_kind(->web) = 3 web, 1 news, 1 suggest, 1 images, 1 videos.
    # ok calls: web (0.005) + mystery_kind(->web, neg cost -> est 0.005) + suggest (0.0005) + videos (0.005) = 0.0155.
    # negative cost_usd still marks reported_cost=True; quota=4 -> capped at 100.0%.
    assert by_m["brave"] == {
        "engine": "brave",
        "calls": 7,
        "ok_calls": 4,
        "by_kind": {"web": 3, "news": 1, "images": 1, "videos": 1, "suggest": 1, "answer": 0},
        "est_cost_usd": 0.0155,
        "reported_cost": True,
        "quota": 4,
        "quota_pct": 100.0,
    }
    # valyu: ok=0 with reported cost 0.0123 still counts 0.0123; ok=1 with 0.0 counts 0.0.
    assert by_m["valyu"] == {
        "engine": "valyu",
        "calls": 2,
        "ok_calls": 1,
        "by_kind": {"web": 1, "news": 0, "images": 0, "videos": 0, "suggest": 0, "answer": 1},
        "est_cost_usd": 0.0123,
        "reported_cost": True,
        "quota": 10,
        "quota_pct": 20.0,
    }
    # exa: 2 failed calls with None cost -> 0.0 cost, reported_cost=False, no quota.
    assert by_m["exa"] == {
        "engine": "exa",
        "calls": 2,
        "ok_calls": 0,
        "by_kind": {"web": 2, "news": 0, "images": 0, "videos": 0, "suggest": 0, "answer": 0},
        "est_cost_usd": 0.0,
        "reported_cost": False,
        "quota": None,
        "quota_pct": None,
    }
    assert monthly["total_est_cost_usd"] == 0.0278

    # Verify sqlite3.Error fallbacks stay intact.
    def _boom():
        raise sqlite3.OperationalError("simulated failure")

    monkeypatch.setattr(st, "_conn", _boom)
    assert st.summary(24) == []
    assert st.monthly_summary(now=fixed_now) == {
        "month": "January 2027",
        "total_calls": 0,
        "total_est_cost_usd": 0.0,
        "engines": [],
    }


def test_stats_covering_indexes_query_plan_and_upgrade(tmp_path, monkeypatch):
    import sqlite3

    # Start with a pre-existing legacy DB that only has idx_eng_ts.
    db_file = tmp_path / "legacy_stats.db"
    raw = sqlite3.connect(str(db_file))
    raw.execute("""
        CREATE TABLE engine_timings (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            ts       REAL NOT NULL,
            engine   TEXT NOT NULL,
            ms       INTEGER NOT NULL,
            ok       INTEGER NOT NULL,
            error    TEXT,
            cost_usd REAL,
            kind     TEXT NOT NULL DEFAULT 'web'
        )
    """)
    raw.execute("CREATE INDEX idx_eng_ts ON engine_timings(ts)")
    raw.executemany(
        "INSERT INTO engine_timings (ts, engine, ms, ok, error, cost_usd, kind) VALUES (?,?,?,?,?,?,?)",
        [(1_800_000_000.0 + i, "brave" if i % 2 == 0 else "exa", 100 + i, 1, None, None, "web")
         for i in range(50)],
    )
    raw.commit()
    raw.close()

    monkeypatch.setenv("TRIVET_DB", str(db_file))
    db_mod = _fresh("db")
    db_mod.reset_init_cache()
    st = _fresh("stats")

    # Opening through stats._conn() upgrades existing DB with both covering indexes.
    with st._conn() as conn:
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(engine_timings)").fetchall()}
        assert {"idx_eng_ts", "idx_eng_monthly_cov", "idx_eng_summary_cov"}.issubset(indexes)

        summary_plan = " ".join(
            r[3] for r in conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT engine, ms, ok, error FROM engine_timings WHERE ts >= ? ORDER BY ts ASC, id ASC",
                (1_800_000_000.0,),
            ).fetchall()
        )
        monthly_plan = " ".join(
            r[3] for r in conn.execute(
                """
                EXPLAIN QUERY PLAN
                SELECT
                    engine,
                    ok,
                    kind,
                    COUNT(*),
                    SUM(CASE WHEN cost_usd IS NOT NULL AND cost_usd >= 0 THEN cost_usd ELSE 0.0 END),
                    SUM(CASE WHEN cost_usd IS NOT NULL AND cost_usd >= 0 THEN 1 ELSE 0 END),
                    MAX(CASE WHEN cost_usd IS NOT NULL THEN 1 ELSE 0 END)
                FROM engine_timings
                WHERE ts >= ?
                GROUP BY engine, ok, kind
                """,
                (1_800_000_000.0,),
            ).fetchall()
        )

    assert "COVERING INDEX idx_eng_summary_cov" in summary_plan
    assert "TEMP B-TREE" not in summary_plan
    assert "COVERING INDEX idx_eng_monthly_cov" in monthly_plan
    assert "TEMP B-TREE" not in monthly_plan


def test_sqlite_first_prefs_reconciliation_edge_cases(env, monkeypatch):
    import base64
    import re

    ps = _fresh("prefs_store")
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["exa"]]
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # 1. prefs_store.save returns the exact updated_at timestamp stored in SQLite.
    ts1 = ps.save({"theme": "dark", "per": "20"}, user="admin")
    assert ts1 is not None
    loaded_map, loaded_ts = ps.load_with_timestamp("admin")
    assert loaded_map == {"theme": "dark", "per": "20"}
    assert loaded_ts == ts1
    assert ps.load("admin") == {"theme": "dark", "per": "20"}

    # 2. _synced_prefs caches map + timestamp on request.state (single SQLite read per request).
    calls = 0
    real_load = app_mod.prefs_store.load_with_timestamp

    def counting_load(user: str = "default"):
        nonlocal calls
        calls += 1
        return real_load(user)

    monkeypatch.setattr(app_mod.prefs_store, "load_with_timestamp", counting_load)

    client_a = _SyncASGIClient(app_mod.app)
    client_a.cookies.set("tv_theme", "light")
    client_a.cookies.set("ms_ss", "strict")
    client_a.cookies.set("tv_prefs_ts", "not-a-float")
    resp = client_a.get("/preferences", headers=hdrs)
    assert resp.status_code == 200
    assert calls == 1
    # SQLite wins for keys it holds (theme=dark, per=20), while missing key (ss) falls back to legacy ms_ss.
    assert 'data-theme="dark"' in resp.text
    assert 'value="20" selected' in resp.text
    assert '<option value="strict" selected>' in resp.text
    # Reconciled cookies preserve security attributes and max-age.
    set_cookies = resp.headers.get_list("set-cookie")
    ts_hdr = [h for h in set_cookies if h.startswith("tv_prefs_ts=")]
    assert len(ts_hdr) == 1
    assert f"Max-Age={app_mod.COOKIE_MAX_AGE}" in ts_hdr[0]
    assert "HttpOnly" in ts_hdr[0]
    assert "SameSite=lax" in ts_hdr[0]

    # 3. Non-finite tv_prefs_ts (inf / nan) cannot block SQLite convergence.
    for bad_ts in ("inf", "-inf", "nan"):
        client_bad = _SyncASGIClient(app_mod.app)
        client_bad.cookies.set("tv_theme", "light")
        client_bad.cookies.set("tv_prefs_ts", bad_ts)
        r_bad = client_bad.get("/preferences", headers=hdrs)
        assert r_bad.status_code == 200
        assert 'data-theme="dark"' in r_bad.text
        assert r_bad.cookies.get("tv_prefs_ts") == repr(ts1)

    # 4. Resetting theme to Auto ("") on another device overrides stale tv_theme="dark".
    ts2 = ps.save({"theme": "", "per": "30"}, user="admin")
    assert ts2 is not None and ts2 > ts1
    r_auto = client_a.get("/preferences", headers=hdrs)
    assert r_auto.status_code == 200
    assert '<html lang="en">' in r_auto.text
    assert 'data-theme=' not in r_auto.text
    assert 'value="30" selected' in r_auto.text
    assert r_auto.cookies.get("tv_theme").strip('"') == ""
    assert r_auto.cookies.get("tv_prefs_ts") == repr(ts2)

    # 5. POST /preferences from a browser with stale cookies writes the newly submitted values,
    #    not the older SQLite values cached earlier in the same request.
    client_stale = _SyncASGIClient(app_mod.app)
    client_stale.cookies.set("tv_theme", "dark")
    client_stale.cookies.set("tv_prefs_ts", repr(ts1))
    page = client_stale.get("/preferences", headers=hdrs)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    # Re-inject stale cookies before POST to simulate submitting an open tab after another device saved.
    client_stale.cookies.set("tv_theme", "dark")
    client_stale.cookies.set("tv_prefs_ts", repr(ts1))
    post_r = client_stale.post(
        "/preferences",
        data={"csrf": csrf, "engines": "brave", "theme": "light", "per": "10"},
        headers=hdrs,
        follow_redirects=False,
    )
    assert post_r.status_code == 303
    _, ts3 = ps.load_with_timestamp("admin")
    assert ts3 is not None and ts3 > ts2
    assert post_r.cookies.get("tv_theme") == "light"
    assert post_r.cookies.get("tv_per") == "10"
    assert post_r.cookies.get("tv_prefs_ts") == repr(ts3)


def test_shared_search_helpers_rate_limit_sizing_and_answer_stats(env, monkeypatch):
    import base64
    from fastapi.testclient import TestClient

    monkeypatch.setenv("EXA_API_KEY", "exa-key")
    monkeypatch.setenv("BRAVE_API_KEY", "brave-key")
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["exa"]]
    client = TestClient(app_mod.app)
    headers = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    rate_calls: list[str] = []
    search_calls: list[dict] = []
    recorded_stats: list[tuple] = []

    def fake_rate_ok(bucket: str, limit: int = app_mod.RATE_LIMIT) -> bool:
        rate_calls.append(bucket)
        return True

    async def fake_search(query, engines, page, per, ss, time_range, **kwargs):
        search_calls.append({
            "query": query, "engines": engines, "page": page, "per": per,
            "ss": ss, "time_range": time_range, **kwargs,
        })
        return {
            "results": [], "merged": [], "ranked": [], "reps": {},
            "user_rules": {}, "blocked_count": 0, "window": [],
            "elapsed": 0.01, "fetch": per + 1, "cached_age": None,
            "personalized": kwargs.get("personalized", True),
        }

    cached_age_holder = [None]

    async def fake_answer(client_arg, engine, query, env_arg, use_cache=True):
        return app_mod.answers.AnswerResult(
            engine, "42", [], ms=120, cached_age=cached_age_holder[0], cost_usd=0.005,
        )

    def fake_record_call(engine, ms, ok, error, kind="search", cost_usd=None):
        recorded_stats.append((engine, ms, ok, error, kind, cost_usd))

    monkeypatch.setattr(app_mod, "_rate_ok", fake_rate_ok)
    monkeypatch.setattr(app_mod, "search", fake_search)
    monkeypatch.setattr(app_mod.answers, "get", fake_answer)
    monkeypatch.setattr(app_mod.stats, "record_call", fake_record_call)

    # 1. Empty queries, bang queries, and instant_only queries never call _rate_ok().
    assert client.get("/search?q=", headers=headers).status_code == 200
    assert client.get("/search?q=!quick", headers=headers).status_code == 200
    assert client.get("/search?q=!g+python", headers=headers, follow_redirects=False).status_code == 302
    assert client.get("/search?q=250+C+to+F", headers=headers).status_code == 200
    assert client.get("/api/search?q=+++", headers=headers).status_code == 400
    assert client.get("/api/search?q=!quick", headers=headers).status_code == 400
    assert client.get("/api/search?q=!g+python", headers=headers).status_code == 200
    assert client.get("/api/search?q=250+C+to+F", headers=headers).status_code == 200
    assert rate_calls == []
    assert search_calls == []

    # 2. /search respects cookie per defaults and IMAGE_PER_CHOICES; /api/search uses limit sizing.
    client.cookies.set("tv_per", "20")
    assert client.get("/search?q=trivet", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == 20
    assert client.get("/search?q=trivet&tab=images&per=48", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == 48
    assert client.get("/search?q=trivet&tab=images&per=99", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == app_mod.IMAGE_PER_DEFAULT
    assert client.get("/api/search?q=trivet", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == 10
    assert client.get("/api/search?q=trivet&limit=35", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == 35
    assert client.get("/api/search?q=trivet&tab=images", headers=headers).status_code == 200
    assert search_calls[-1]["per"] == app_mod.IMAGE_PER_DEFAULT

    # 3. Uncached synchronous quick answers record stats on both /search and /api/search; cached ones do not.
    client.cookies.set("tv_answer", "1")
    client.cookies.set("tv_answer_engine", "exa")
    cached_age_holder[0] = None
    assert client.get("/search?q=meaning&answer=1", headers=headers).status_code == 200
    assert client.get("/api/search?q=meaning&include_answer=1", headers=headers).status_code == 200
    assert len(recorded_stats) == 2
    assert recorded_stats == [("exa", 120, True, "", "answer", 0.005)] * 2

    cached_age_holder[0] = 5.0
    assert client.get("/search?q=meaning&answer=1", headers=headers).status_code == 200
    assert client.get("/api/search?q=meaning&include_answer=1", headers=headers).status_code == 200
    assert len(recorded_stats) == 2


def test_preferences_restore_diff_preview_and_inline_form(env, monkeypatch):
    import base64
    import re

    _fresh("secrets_store")
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["firecrawl"]]
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # Current defaults: engines=brave (recommended default), theme="" (System), ss="moderate", per="10", newtab="0".
    code = app_mod._encode_prefs_hash({
        "engines": "firecrawl",
        "theme": "dark",
        "ss": "strict",
        "per": "20",
        "newtab": "1",
        "suggest": "1",
        "suggest_engine": "auto",
        "answer": "0",
        "answer_engine": "",
        "answer_auto": "0",
        "deep": "auto",
        "affinity": "0",
    })
    res = client.get(f"/preferences?restore={code}", headers=hdrs)
    assert res.status_code == 200
    assert "set-cookie" not in res.headers

    # Inline banner with human-readable diff preview.
    assert 'class="restore-banner"' in res.text
    assert "Ready to restore preferences" in res.text
    assert "Engines: Brave &rarr; Firecrawl" in res.text
    assert "Theme: System &rarr; Dark" in res.text
    assert "Safesearch: Moderate &rarr; Strict" in res.text
    assert "Results: 10 per page &rarr; 20 per page" in res.text
    assert "Open results in a new tab: Off &rarr; On" in res.text

    # Inline POST /preferences restore form with CSRF, action=restore, restore code, Restore settings button, and Cancel link.
    banner_match = re.search(
        r'<section class="restore-banner".*?</section>', res.text, re.DOTALL
    )
    assert banner_match is not None
    banner_html = banner_match.group(0)
    assert '<form class="restore-actions" action="/preferences" method="post">' in banner_html
    assert 'name="action" value="restore"' in banner_html
    assert f'name="restore" value="{code}"' in banner_html
    assert "Restore settings</button>" in banner_html
    assert '<a class="restore-cancel" href="/preferences">Cancel</a>' in banner_html
    csrf_match = re.search(r'name="csrf" value="([^"]+)"', banner_html)
    assert csrf_match is not None

    # Manual restore form in sync_box remains available.
    assert 'id="restore-hash-input"' in res.text

    # Submitting the inline form applies the settings.
    post_res = client.post(
        "/preferences",
        data={"csrf": csrf_match.group(1), "action": "restore", "restore": code},
        headers=hdrs,
        follow_redirects=False,
    )
    assert post_res.status_code == 303
    assert "restored=1" in post_res.headers["location"]
    assert post_res.cookies["tv_theme"] == "dark"
    assert post_res.cookies["tv_per"] == "20"
    assert post_res.cookies["tv_newtab"] == "1"


def test_preferences_restore_unchanged_and_unconfigured_normalization(env, monkeypatch):
    import base64
    import re

    _fresh("secrets_store")
    app_mod = _fresh("app")
    # Only Firecrawl is configured (not an answer provider in answers.available unless supported;
    # patch _answer_specs to [] so we test unconfigured answer provider normalization deterministically).
    app_mod.ENGINES = [app_mod.BY_NAME["firecrawl"]]
    monkeypatch.setattr(app_mod, "_answer_specs", lambda: [])
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # 1. Unchanged restore code (using the current page's own prefs_hash) shows explicit no-changes message.
    base_page = client.get("/preferences", headers=hdrs)
    assert base_page.status_code == 200
    m = re.search(r'id="prefs-hash-input"[^>]*value="([^"]+)"', base_page.text)
    assert m is not None
    same_code = m.group(1)

    same_res = client.get(f"/preferences?restore={same_code}", headers=hdrs)
    assert same_res.status_code == 200
    assert "set-cookie" not in same_res.headers
    assert "No changes to restore" in same_res.text
    assert "These settings already match your current preferences." in same_res.text
    assert '<ul class="restore-diff">' not in same_res.text

    # 2. Restore code referencing an unconfigured engine and unconfigured answer provider is normalized
    #    via _validate_restored_prefs so the preview matches what POST /preferences actually applies.
    unconfigured_code = app_mod._encode_prefs_hash({
        "engines": "brave,exa",
        "theme": "dark",
        "ss": "moderate",
        "per": "10",
        "newtab": "0",
        "suggest": "1",
        "suggest_engine": "serper",
        "answer": "1",
        "answer_engine": "perplexity",
        "answer_auto": "1",
        "deep": "auto",
        "affinity": "0",
    })
    norm_res = client.get(f"/preferences?restore={unconfigured_code}", headers=hdrs)
    assert norm_res.status_code == 200
    assert "set-cookie" not in norm_res.headers
    banner_match = re.search(
        r'<section class="restore-banner".*?</section>', norm_res.text, re.DOTALL
    )
    assert banner_match is not None
    banner_html = banner_match.group(0)
    assert "Theme: System &rarr; Dark" in banner_html
    # Unconfigured engines/answer/suggest providers are stripped/normalized, so they must not appear as false diffs.
    assert "Quick answer:" not in banner_html
    assert "Answer engine:" not in banner_html
    assert "Suggestions engine:" not in banner_html
    assert "Engines:" not in banner_html


def test_unified_keyboard_shortcuts_help_and_preferences(env, monkeypatch):
    import base64
    import re

    _fresh("secrets_store")
    rd = _fresh("render")
    app_mod = _fresh("app")
    app_mod.ENGINES = [app_mod.BY_NAME["firecrawl"]]
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    # Both KB_HELP_HTML and /preferences must reflect all shortcuts from KB_SHORTCUTS / APP_JS.
    prefs_res = client.get("/preferences", headers=hdrs)
    assert prefs_res.status_code == 200
    kb_ref_match = re.search(r'<p class="sub kb-ref">.*?</p>', prefs_res.text, re.DOTALL)
    assert kb_ref_match is not None
    kb_ref_html = kb_ref_match.group(0)

    expected_keys = ("j", "↓", "k", "↑", "Enter", "Shift", "t", "o", "1", "2", "3", "4", "q", "/", "?", "Esc")
    for key in expected_keys:
        assert f'<kbd class="kbd">{key}</kbd>' in rd.KB_HELP_HTML
        assert f'<kbd class="kbd">{key}</kbd>' in kb_ref_html

    # Enter is open result; Shift+Enter, t, and o are grouped together as open in new tab (not conflated with Enter).
    assert (
        '<div class="kb-row"><dt>Open result</dt><dd><kbd class="kbd">Enter</kbd></dd></div>'
        in rd.KB_HELP_HTML
    )
    assert (
        '<div class="kb-row"><dt>Open in new tab</dt><dd>'
        '<kbd class="kbd">Shift</kbd><span>+</span><kbd class="kbd">Enter</kbd>'
        '<span>/</span><kbd class="kbd">t</kbd><span>/</span><kbd class="kbd">o</kbd></dd></div>'
        in rd.KB_HELP_HTML
    )
    assert (
        '<kbd class="kbd">Enter</kbd> open result · '
        '<kbd class="kbd">Shift</kbd>+<kbd class="kbd">Enter</kbd>/<kbd class="kbd">t</kbd>/<kbd class="kbd">o</kbd> open in new tab'
        in kb_ref_html
    )
    assert "Switch tabs" in rd.KB_HELP_HTML and "switch tabs" in kb_ref_html
    assert "Quick answer" in rd.KB_HELP_HTML and "quick answer" in kb_ref_html


def test_settings_list_helper_semantic_markup_and_item_scoped_labels():
    from dataclasses import replace
    from html.parser import HTMLParser
    from types import SimpleNamespace
    import render as rd
    from providers import BY_NAME

    class _DOMCollector(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.controls: list[dict] = []
            self.headings: list[tuple[str, str, str]] = []
            self.uls: list[dict] = []
            self.li_count = 0
            self._cur_ctrl: dict | None = None
            self._cur_heading: list | None = None

        def handle_starttag(self, tag, attrs):
            attr_d = dict(attrs)
            if tag == "ul":
                self.uls.append(attr_d)
            elif tag == "li":
                self.li_count += 1
            elif tag in ("button", "a"):
                self._cur_ctrl = {"tag": tag, "attrs": attr_d, "text": ""}
            elif tag in ("h1", "h2", "h3", "h4"):
                self._cur_heading = [tag, attr_d.get("class", ""), ""]

        def handle_data(self, data):
            if self._cur_ctrl is not None:
                self._cur_ctrl["text"] += data
            if self._cur_heading is not None:
                self._cur_heading[2] += data

        def handle_endtag(self, tag):
            if self._cur_ctrl is not None and tag == self._cur_ctrl["tag"]:
                self._cur_ctrl["text"] = self._cur_ctrl["text"].strip()
                self.controls.append(self._cur_ctrl)
                self._cur_ctrl = None
            if self._cur_heading is not None and tag == self._cur_heading[0]:
                self.headings.append((
                    self._cur_heading[0],
                    self._cur_heading[1],
                    self._cur_heading[2].strip(),
                ))
                self._cur_heading = None

    def _parse(html_text: str) -> _DOMCollector:
        parser = _DOMCollector()
        parser.feed(html_text)
        return parser

    # 1. Shared CSS resets list bullets/margins/padding and styles row headings.
    assert ".slist{list-style:none;margin:0;padding:0}" in rd.CSS
    assert ".srow-title{" in rd.CSS

    # 2. Direct helper behavior: empty state, semantic ul/li, and HTML escaping.
    assert rd._settings_list([], "dlist", empty_text="Nothing <here>") == (
        '<p class="empty">Nothing &lt;here&gt;</p>'
    )
    assert rd._settings_list([], "keys") == ""
    non_empty_list = rd._settings_list(["<span>A</span>", "<span>B</span>"], "dlist")
    assert non_empty_list == (
        '<ul class="slist dlist" role="list"><li><span>A</span></li><li><span>B</span></li></ul>'
    )

    tricky = 'A "quoted" & <tag> \'item\''
    btn_html = rd._settings_action_button("Delete", tricky, context="capsule", cls="kdel")
    assert 'aria-label="Delete capsule A &quot;quoted&quot; &amp; &lt;tag&gt; &#x27;item&#x27;"' in btn_html
    link_html = rd._settings_action_link("Edit", tricky, "/settings/capsules?edit=a&b=1", context="capsule")
    assert 'aria-label="Edit capsule A &quot;quoted&quot; &amp; &lt;tag&gt; &#x27;item&#x27;"' in link_html
    assert 'href="/settings/capsules?edit=a&amp;b=1"' in link_html

    # 3. keys_page: ul/li, h2 row headings, Save/Test/Remove item-scoped aria-labels.
    brave = BY_NAME["brave"]
    tricky_spec = replace(BY_NAME["exa"], label='Exa "Pro" & <Search>')
    keys_status = {
        brave.env[0]: {"stored": True, "source": "saved", "readable": True, "last4": "1234"},
        tricky_spec.env[0]: {"stored": True, "source": "saved", "readable": True, "last4": "5678"},
    }
    keys_html = rd.keys_page([brave, tricky_spec], keys_status, True, "tok")
    keys_dom = _parse(keys_html)
    assert any("keys" in u.get("class", "").split() and u.get("role") == "list" for u in keys_dom.uls)
    assert keys_dom.li_count == 2
    assert ("h2", "srow-title", brave.label) in keys_dom.headings
    assert ("h2", "srow-title", tricky_spec.label) in keys_dom.headings
    key_btn_labels = {
        c["attrs"].get("aria-label")
        for c in keys_dom.controls
        if c["tag"] == "button" and c["text"] in ("Save", "Test", "Remove")
    }
    assert key_btn_labels == {
        f"Save API key for {brave.label}",
        f"Test API key for {brave.label}",
        f"Remove API key for {brave.label}",
        f"Save API key for {tricky_spec.label}",
        f"Test API key for {tricky_spec.label}",
        f"Remove API key for {tricky_spec.label}",
    }
    for c in keys_dom.controls:
        if c["tag"] == "button" and c["text"] in ("Save", "Test", "Remove"):
            assert c["attrs"]["aria-label"].startswith(c["text"])
    assert 'aria-label="Save API key for Exa &quot;Pro&quot; &amp; &lt;Search&gt;"' in keys_html

    # 4. domains_page: empty state has p.empty without ul; non-empty has ul/li, h2, Update/Remove labels.
    empty_dom_html = rd.domains_page([], "tok")
    assert '<p class="empty">' in empty_dom_html
    assert "<ul" not in empty_dom_html

    dom_rules = [
        {"domain": "example.com", "action": "raise", "note": "Good"},
        {"domain": "spam.test", "action": "block", "note": ""},
    ]
    dom_html = rd.domains_page(dom_rules, "tok")
    dom_dom = _parse(dom_html)
    assert any("dlist" in u.get("class", "").split() and u.get("role") == "list" for u in dom_dom.uls)
    assert dom_dom.li_count == 2
    assert ("h2", "srow-title", "example.com") in dom_dom.headings
    assert ("h2", "srow-title", "spam.test") in dom_dom.headings
    dom_btn_labels = {
        c["attrs"].get("aria-label")
        for c in dom_dom.controls
        if c["tag"] == "button" and c["text"] in ("Update", "Remove")
    }
    assert dom_btn_labels == {
        "Update rule for example.com",
        "Remove rule for example.com",
        "Update rule for spam.test",
        "Remove rule for spam.test",
    }

    # 5. capsules_page: empty custom list renders p.empty without extra ul; non-empty has h3 under h2.sect.
    builtin_cap = SimpleNamespace(
        slug="indie", name="Indie Web", description="Small web", builtin=True,
        enabled=True, kind="indie", include_domains=[], exclude_domains=[],
        keywords="", time_range="any",
    )
    custom_cap = SimpleNamespace(
        slug="py-docs", name='Python "Docs" & <Ref>', description="Official docs", builtin=False,
        enabled=False, kind="custom", include_domains=["docs.python.org"], exclude_domains=[],
        keywords="", time_range="any",
    )
    empty_custom_caps = rd.capsules_page([builtin_cap], None, "tok")
    assert '<p class="empty">' in empty_custom_caps
    assert len(_parse(empty_custom_caps).uls) == 1

    caps_html = rd.capsules_page([builtin_cap, custom_cap], None, "tok")
    caps_dom = _parse(caps_html)
    assert len(caps_dom.uls) == 2
    assert all("clist" in u.get("class", "").split() and u.get("role") == "list" for u in caps_dom.uls)
    assert caps_dom.li_count == 2
    assert ("h3", "srow-title", "Indie Web") in caps_dom.headings
    assert ("h3", "srow-title", custom_cap.name) in caps_dom.headings
    cap_action_labels = {
        (c["tag"], c["text"], c["attrs"].get("aria-label"))
        for c in caps_dom.controls
        if c["text"] in ("Hide", "Show", "Edit", "Delete")
    }
    assert cap_action_labels == {
        ("button", "Hide", "Hide capsule Indie Web"),
        ("button", "Show", f"Show capsule {custom_cap.name}"),
        ("a", "Edit", f"Edit capsule {custom_cap.name}"),
        ("button", "Delete", f"Delete capsule {custom_cap.name}"),
    }
    assert 'aria-label="Edit capsule Python &quot;Docs&quot; &amp; &lt;Ref&gt;"' in caps_html

    # 6. bangs_page: empty state has p.empty without ul; non-empty has h3 under h2.sect and Edit/Delete labels.
    empty_bangs_html = rd.bangs_page([], 100, None, "tok")
    assert '<p class="empty">' in empty_bangs_html
    assert "<ul" not in empty_bangs_html

    custom_bangs = [
        {"trigger": "gh", "name": "GitHub", "template": "https://github.com/search?q=%s"},
        {"trigger": "q&a", "name": 'Q&A "Site"', "template": "https://qa.example/?q=%s"},
    ]
    bangs_html = rd.bangs_page(custom_bangs, 100, None, "tok")
    bangs_dom = _parse(bangs_html)
    assert len(bangs_dom.uls) == 1
    assert "blist" in bangs_dom.uls[0].get("class", "").split()
    assert bangs_dom.uls[0].get("role") == "list"
    assert bangs_dom.li_count == 2
    assert ("h3", "srow-title", "GitHub") in bangs_dom.headings
    assert ("h3", "srow-title", 'Q&A "Site"') in bangs_dom.headings
    bang_action_labels = {
        (c["tag"], c["text"], c["attrs"].get("aria-label"))
        for c in bangs_dom.controls
        if c["text"] in ("Edit", "Delete")
    }
    assert bang_action_labels == {
        ("a", "Edit", "Edit bang !gh"),
        ("button", "Delete", "Delete bang !gh"),
        ("a", "Edit", "Edit bang !q&a"),
        ("button", "Delete", "Delete bang !q&a"),
    }
    assert 'aria-label="Edit bang !q&amp;a"' in bangs_html


def test_domain_wildcard_and_path_validation_in_set_rule_and_json_import(env):
    import json
    import pytest

    doms = _fresh("domains")

    # Path-scoped wildcard on multi-tenant root is rejected with whole-domain guidance.
    with pytest.raises(ValueError) as exc_path_wc:
        doms.set_rule("*://*.github.io/spam/*", "block")
    assert "whole domains" in str(exc_path_wc.value).lower()
    assert "spammer.github.io" in str(exc_path_wc.value)
    assert doms.rules_map() == {}

    # Plain URL path is rejected.
    with pytest.raises(ValueError) as exc_path:
        doms.set_rule("https://example.com/spam/page", "block")
    assert "whole domains" in str(exc_path.value).lower()
    assert doms.rules_map() == {}

    # Wildcard on multi-tenant root without path is rejected.
    with pytest.raises(ValueError) as exc_root:
        doms.set_rule("*://*.github.io/*", "block")
    assert "multi-tenant" in str(exc_root.value).lower()
    assert doms.rules_map() == {}

    # Specific subdomain on multi-tenant host is allowed.
    assert doms.set_rule("spammer.github.io", "block", "known spam") == "spammer.github.io"
    assert doms.get_rule("spammer.github.io")["note"] == "known spam"

    # All JSON import shapes enforce allow_paths=False and forbidden wildcard root checks.
    payloads = [
        json.dumps(["*://*.github.io/spam/*", "*://*.vercel.app/*", "good1.example"]),
        json.dumps([
            {"domain": "*://*.github.io/spam/*", "action": "block"},
            {"domain": "good2.example", "action": "raise", "note": "ok"},
        ]),
        json.dumps({
            "version": 1,
            "rules": [
                {"domain": "example.com/only-path", "action": "block"},
                {"domain": "*.pages.dev", "action": "block"},
                {"domain": "good3.example", "action": "pin"},
            ],
        }),
        json.dumps({
            "block": ["*://*.github.io/spam/*", "good4.example"],
        }),
    ]
    for raw in payloads:
        added, skipped = doms.import_text(raw)
        assert added == 1
        assert skipped >= 1

    rmap = doms.rules_map()
    assert "github.io" not in rmap
    assert "vercel.app" not in rmap
    assert "pages.dev" not in rmap
    assert "example.com" not in rmap
    for ok_dom in ("good1.example", "good2.example", "good3.example", "good4.example"):
        assert ok_dom in rmap


def test_inherited_domain_rule_clear_override_and_flash_undo_banner(env, monkeypatch):
    import hmac
    from providers import BY_NAME, EngineResult, Hit

    doms = _fresh("domains")
    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "b"}

    async def fake_run(cli, spec, query, limit, env_d, timeout, opts, mode="web"):
        return EngineResult("brave", ok=True, ms=15, hits=[
            Hit("Python Docs", "https://docs.example.com/guide", "python docs", "brave", 1),
        ])

    monkeypatch.setattr(app_mod, "run_engine", fake_run)
    client = _SyncASGIClient(app_mod.app)

    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    assert sess_cookie
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    # Seed parent rule with a note; subdomain result inherits it.
    doms.set_rule("example.com", "raise", "trusted docs")
    r_search = client.get("/search?q=python&engines=brave")
    assert r_search.status_code == 200
    assert "Rule inherited from example.com" in r_search.text
    assert 'name="matched_domain" value="example.com"' in r_search.text
    assert "Clear inherited rule (example.com)" in r_search.text

    # Clicking Normal on the subdomain menu targets matched_domain and clears example.com.
    search_url = "/search?q=python&engines=brave"
    r_clear = client.post(
        "/domains/action",
        data={
            "csrf": csrf,
            "domain": "docs.example.com",
            "matched_domain": "example.com",
            "action": "normal",
            "next": search_url,
        },
        follow_redirects=False,
    )
    assert r_clear.status_code == 303
    assert r_clear.headers["location"] == search_url  # clean URL, no query params added
    assert doms.match_rule("docs.example.com", doms.rules_map()) is None
    flash_val = r_clear.cookies.get(app_mod._DOMAIN_FLASH_COOKIE)
    assert flash_val
    set_cookie_hdr = "\n".join(r_clear.headers.get_list("set-cookie"))
    assert "httponly" in set_cookie_hdr.lower()

    # Follow redirect: banner renders once with Undo + Manage domains, then cookie is cleared.
    client.cookies.set(app_mod._DOMAIN_FLASH_COOKIE, flash_val)
    r_after = client.get(search_url)
    assert r_after.status_code == 200
    assert 'class="dbanner" role="status"' in r_after.text
    assert "Cleared rule for <b>example.com</b>." in r_after.text
    assert 'name="undo" value="1"' in r_after.text
    assert 'name="action" value="raise"' in r_after.text
    assert 'name="note" value="trusted docs"' in r_after.text
    assert "Manage domains →" in r_after.text

    # Reloading without the flash cookie does not show the banner again.
    client.cookies.pop(app_mod._DOMAIN_FLASH_COOKIE, None)
    r_reload = client.get(search_url)
    assert 'class="dbanner"' not in r_reload.text

    # Undo rejects bad CSRF.
    r_bad_undo = client.post(
        "/domains/action",
        data={
            "csrf": "forged",
            "domain": "example.com",
            "action": "raise",
            "note": "trusted docs",
            "undo": "1",
            "next": search_url,
        },
        follow_redirects=False,
    )
    assert r_bad_undo.status_code == 303 and "error=" in r_bad_undo.headers["location"]
    assert doms.get_rule("example.com") is None

    # Valid Undo restores exact prior action and note.
    r_undo = client.post(
        "/domains/action",
        data={
            "csrf": csrf,
            "domain": "example.com",
            "action": "raise",
            "note": "trusted docs",
            "undo": "1",
            "next": search_url,
        },
        follow_redirects=False,
    )
    assert r_undo.status_code == 303
    restored = doms.get_rule("example.com")
    assert restored is not None
    assert restored["action"] == "raise"
    assert restored["note"] == "trusted docs"

    # Setting a non-clear tier on docs.example.com creates a subdomain override without touching example.com.
    r_override = client.post(
        "/domains/action",
        data={
            "csrf": csrf,
            "domain": "docs.example.com",
            "matched_domain": "example.com",
            "action": "pin",
            "next": search_url,
        },
        follow_redirects=False,
    )
    assert r_override.status_code == 303
    assert doms.get_rule("docs.example.com")["action"] == "pin"
    assert doms.get_rule("example.com")["action"] == "raise"

    # Undoing a brand-new override deletes it.
    r_undo_new = client.post(
        "/domains/action",
        data={
            "csrf": csrf,
            "domain": "docs.example.com",
            "action": "normal",
            "note": "",
            "undo": "1",
            "next": search_url,
        },
        follow_redirects=False,
    )
    assert r_undo_new.status_code == 303
    assert doms.get_rule("docs.example.com") is None
    assert doms.get_rule("example.com")["action"] == "raise"


def test_domains_page_placeholder_helper_inline_notes_and_remove_confirm(env):
    import hmac

    doms = _fresh("domains")
    app_mod = _fresh("app")
    client = _SyncASGIClient(app_mod.app)

    login = client.post("/login", data={"password": "hunter2", "next": "/"}, follow_redirects=False)
    sess_cookie = login.cookies.get(app_mod.auth.COOKIE_NAME)
    client.cookies.set(app_mod.auth.COOKIE_NAME, sess_cookie)
    csrf = hmac.new(sess_cookie.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]

    doms.set_rule("example.com", "raise", "initial note")
    page = client.get("/settings/domains")
    assert page.status_code == 200
    assert 'placeholder="example.com or sub.github.io"' in page.text
    assert "Rules apply to whole domains" in page.text
    assert 'type="text" name="note" value="initial note" maxlength="160"' in page.text
    assert 'data-confirm="Remove rule for example.com?"' in page.text

    # Updating row note persists the updated note.
    upd = client.post(
        "/settings/domains",
        data={
            "csrf": csrf,
            "mode": "save",
            "domain": "example.com",
            "action": "pin",
            "note": "updated inline note",
        },
        follow_redirects=False,
    )
    assert upd.status_code == 303
    rule = doms.get_rule("example.com")
    assert rule["action"] == "pin"
    assert rule["note"] == "updated inline note"

    # Submitting a path wildcard on /settings/domains returns a clear validation error.
    bad = client.post(
        "/settings/domains",
        data={
            "csrf": csrf,
            "mode": "save",
            "domain": "*://*.github.io/spam/*",
            "action": "block",
            "note": "",
        },
        follow_redirects=False,
    )
    assert bad.status_code == 303
    assert "error=" in bad.headers["location"]
    assert doms.get_rule("github.io") is None


def test_query_parser_verbatim_matching_and_cache_signature(env):
    qp = _fresh("query_parser")

    plain = qp.parse("asyncio create_task")
    verb = qp.parse("asyncio create_task", verbatim=True)
    assert plain.verbatim is False
    assert verb.verbatim is True
    assert plain.has_operators is False
    assert verb.has_operators is True
    assert plain.cache_signature() == ""
    assert verb.cache_signature() != ""
    assert plain.cache_signature() != verb.cache_signature()

    # Case-insensitive word-boundary token matching across title, snippet, and URL
    assert qp.matches_hit(verb, "docs.python.org", "https://docs.python.org/3/library/asyncio.html",
                          title="Using Asyncio Create_Task", snippet="Coroutines") is True
    assert qp.matches_hit(verb, "example.com", "https://example.com/blog",
                          title="Python guide", snippet="Call asyncio create_task in Python") is True
    assert qp.matches_hit(verb, "example.com", "https://example.com/asyncio%20create_task",
                          title="Other", snippet="asyncio create_task") is True
    assert qp.matches_hit(verb, "example.com", "https://example.com/python-tasks",
                          title="Asyncio tasks", snippet="create_task schedules coroutines") is True
    assert qp.matches_hit(verb, "example.com", "https://example.com/python-tasks",
                          title="Asyncio tasks", snippet="schedules coroutines") is False

    # Works alongside operators and isolates cache_signature for verbatim
    op_plain = qp.parse("site:docs.python.org asyncio create_task")
    op_verb = qp.parse("site:docs.python.org asyncio create_task", verbatim=True)
    assert op_plain.cache_signature() != op_verb.cache_signature()
    assert qp.matches_hit(op_verb, "docs.python.org", "https://docs.python.org/task",
                          title="asyncio create_task", snippet="docs") is True
    assert qp.matches_hit(op_verb, "other.org", "https://other.org/task",
                          title="asyncio create_task", snippet="docs") is False
    assert qp.matches_hit(op_verb, "docs.python.org", "https://docs.python.org/task",
                          title="asyncio", snippet="create_task separately") is True
    # Explicit quoted phrase in verbatim mode stays contiguous within a single field
    op_verb_quoted = qp.parse('site:docs.python.org "asyncio create_task"', verbatim=True)
    assert qp.matches_hit(op_verb_quoted, "docs.python.org", "https://docs.python.org/task",
                          title="asyncio", snippet="create_task separately") is False


def test_exact_phrase_word_boundaries_field_isolation_and_curly_quotes(env):
    qp = _fresh("query_parser")

    # Word boundary enforcement: "cat" must not match "Caterpillar Tractor" or "wildcat"
    p_cat = qp.parse('"cat"')
    assert qp.matches_hit(p_cat, "example.com", "https://example.com/machines",
                          title="Caterpillar Tractor", snippet="Heavy equipment") is False
    assert qp.matches_hit(p_cat, "example.com", "https://example.com/wildcat",
                          title="Wildcat habitat", snippet="Wildcat facts") is False
    assert qp.matches_hit(p_cat, "example.com", "https://example.com/pets",
                          title="My cat.", snippet="Caring for pets") is True
    assert qp.matches_hit(p_cat, "example.com", "https://example.com/pets",
                          title="Pets", snippet="Best cat-food brands") is True

    # Unicode alphanumeric boundary: "caf" must not match "café"
    p_caf = qp.parse('"caf"')
    assert qp.matches_hit(p_caf, "example.com", "https://example.com/paris",
                          title="Best café in Paris", snippet="Coffee guide") is False

    # Cross-field isolation: "foo bar" must not bridge title -> snippet or snippet -> url
    p_fb = qp.parse('"foo bar"')
    assert qp.matches_hit(p_fb, "example.com", "https://example.com/page",
                          title="All about foo", snippet="bar is next") is False
    assert qp.matches_hit(p_fb, "example.com", "https://example.com/bar",
                          title="Guide", snippet="ends with foo") is False
    assert qp.matches_hit(p_fb, "example.com", "https://example.com/page",
                          title="All about foo bar", snippet="unrelated") is True
    assert qp.matches_hit(p_fb, "example.com", "https://example.com/page",
                          title="Guide", snippet="contains foo   bar inside") is True

    # Typographic quote and curly apostrophe normalization
    p_dont = qp.parse('"don\'t"')
    assert qp.matches_hit(p_dont, "example.com", "https://example.com/post",
                          title="Why I don\u2019t use globals", snippet="Notes") is True
    assert qp.matches_hit(p_dont, "example.com", "https://example.com/post",
                          title="Do's and don\u2019ts", snippet="Style guide") is False
    p_curly = qp.parse('"don\u2019t panic"')
    assert qp.matches_hit(p_curly, "example.com", "https://example.com/guide",
                          title="Guide", snippet="Always remember: don't panic!") is True


def test_verbatim_token_matching_and_quoted_phrases(env):
    qp = _fresh("query_parser")

    # Multi-word verbatim query requires every token with word boundaries across fields
    p_verb = qp.parse("rust borrow checker", verbatim=True)
    assert qp.matches_hit(p_verb, "doc.rust-lang.org", "https://doc.rust-lang.org/book",
                          title="Rust Ownership", snippet="Understanding the borrow checker") is True
    assert qp.matches_hit(p_verb, "example.com", "https://example.com/rust",
                          title="Borrow rules", snippet="The checker enforces safety") is True
    # Substrings of longer words must not satisfy word-boundary token checks
    assert qp.matches_hit(p_verb, "example.com", "https://example.com/page",
                          title="Crusty bread", snippet="Borrowed checkers game") is False
    # Missing token fails
    assert qp.matches_hit(p_verb, "doc.rust-lang.org", "https://doc.rust-lang.org/book",
                          title="Rust Ownership", snippet="Understanding lifetimes") is False

    # Explicit quoted phrase in verbatim mode stays contiguous within a single field
    p_mixed = qp.parse('rust "borrow checker"', verbatim=True)
    assert qp.matches_hit(p_mixed, "example.com", "https://example.com/rust",
                          title="How to borrow", snippet="checker internals") is False
    assert qp.matches_hit(p_mixed, "example.com", "https://example.com/page",
                          title="Rust Guide", snippet="The borrow checker prevents data races") is True

    # Curly apostrophes normalize in verbatim mode
    p_apos = qp.parse("don't panic", verbatim=True)
    assert qp.matches_hit(p_apos, "example.com", "https://example.com/guide",
                          title="Don\u2019t forget", snippet="Never panic in production") is True

    # Operator-only verbatim query does not require literal operator token in hit text
    p_op_only = qp.parse("site:docs.rs", verbatim=True)
    assert qp.matches_hit(p_op_only, "docs.rs", "https://docs.rs/tokio",
                          title="Tokio crate", snippet="Async runtime") is True


def test_cache_signature_order_invariant_and_reordered_cache_reuse(env, monkeypatch):
    import providers

    qp = _fresh("query_parser")

    # Reordered site:, -site:, exact phrases, -term, and path operators produce the same signature
    q1 = qp.parse('site:a.com site:b.com -site:x.org -site:y.org -foo -bar "alpha beta" "gamma delta" rust')
    q2 = qp.parse('site:b.com site:a.com -site:y.org -site:x.org -bar -foo "gamma delta" "alpha beta" rust')
    assert q1.cache_signature() == q2.cache_signature()
    assert q1.cache_signature() != ""

    p1 = qp.parse("site:docs.rs/tokio site:docs.rs/serde async")
    p2 = qp.parse("site:docs.rs/serde site:docs.rs/tokio async")
    assert p1.cache_signature() == p2.cache_signature()

    # Deduplication even when ParsedQuery is constructed directly
    manual_a = qp.ParsedQuery(
        raw="q", clean_query="q",
        include_domains=("B.COM", "a.com", "a.com"),
        exclude_domains=("z.org", "m.org"),
        exact_phrases=("Don\u2019t Panic", "Hello World"),
        exclude_terms=("Beta", "alpha"),
        include_paths=(("b.com", "/Z"), ("a.com", "/a"), ("a.com", "/A")),
    )
    manual_b = qp.ParsedQuery(
        raw="q", clean_query="q",
        include_domains=("a.com", "b.com"),
        exclude_domains=("m.org", "z.org"),
        exact_phrases=("hello world", "don't panic"),
        exclude_terms=("alpha", "beta"),
        include_paths=(("a.com", "/a"), ("b.com", "/z")),
    )
    assert manual_a.cache_signature() == manual_b.cache_signature()

    # End-to-end cache reuse for reordered operators in app.py
    env.setenv("BRAVE_API_KEY", "test-key")
    app = _fresh("app")
    calls: list[tuple[str, str]] = []

    async def fake_run_engine(client, spec, query, fetch, env_map, timeout, opts,
                              mode="web", bypass_breaker=False):
        calls.append((spec.name, query))
        return providers.EngineResult(
            name=spec.name, ok=True, ms=15,
            hits=[
                providers.Hit(title="Rust on A", url="https://a.com/rust",
                              snippet="Rust guide on A", engine=spec.name, rank=1),
                providers.Hit(title="Rust on B", url="https://b.com/rust",
                              snippet="Rust guide on B", engine=spec.name, rank=2),
            ],
        )

    monkeypatch.setattr(app, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app.app)
    auth_mod = _fresh("auth")
    hdrs = {"Cookie": f"{auth_mod.COOKIE_NAME}={auth_mod.issue_token('admin')}"}

    r1 = client.get("/api/search?q=site:a.com+site:b.com+rust&engines=brave", headers=hdrs)
    assert r1.status_code == 200
    assert len(calls) == 1

    r2 = client.get("/api/search?q=site:b.com+site:a.com+rust&engines=brave", headers=hdrs)
    assert r2.status_code == 200
    assert len(calls) == 1
    assert r2.json()["cached_age_s"] is not None
    assert [x["url"] for x in r1.json()["results"]] == [x["url"] for x in r2.json()["results"]]


def test_verbatim_upstream_hints_cache_isolation_and_fast_tier_scheduling(env, monkeypatch):
    import providers

    # 1. _scoped_query forwards verbatim quoting hints safely within the 450-char budget
    assert providers._scoped_query(
        "rust borrow checker",
        providers.QueryOpts(verbatim=True),
    ) == '"rust" "borrow" "checker"'
    assert providers._scoped_query(
        'rust "borrow checker"',
        providers.QueryOpts(verbatim=True, include_domains=("doc.rust-lang.org",)),
    ) == '"rust" "borrow checker" site:doc.rust-lang.org'
    assert providers._scoped_query(
        "rust borrow checker",
        providers.QueryOpts(verbatim=False),
    ) == "rust borrow checker"
    # Budget guard: long query near 450 chars falls back safely without exceeding 450
    long_q = " ".join(f"tok{i:02d}" for i in range(60))  # 359 chars unquoted, 479 chars quoted
    scoped_long = providers._scoped_query(long_q, providers.QueryOpts(verbatim=True))
    assert len(scoped_long) <= 450
    assert scoped_long == long_q

    # 2. Verbatim cache isolation and fast-tier-first scheduling in app.py
    env.setenv("BRAVE_API_KEY", "test-key")
    env.setenv("VALYU_API_KEY", "test-key")
    app = _fresh("app")

    seen: list[tuple[str, bool]] = []
    fast_verbatim_hits: list[providers.Hit] = []

    async def fake_run_engine(client, spec, query, fetch, env_map, timeout, opts,
                              mode="web", bypass_breaker=False):
        seen.append((spec.name, opts.verbatim))
        if spec.name == "brave":
            if opts.verbatim:
                return providers.EngineResult(name="brave", ok=True, ms=20, hits=list(fast_verbatim_hits))
            return providers.EngineResult(
                name="brave", ok=True, ms=20,
                hits=[
                    providers.Hit(
                        title=f"Rust memory guide {i}",
                        url=f"https://nonverb-{i}.example/post",
                        snippet="Ownership and lifetimes overview",
                        engine="brave", rank=i + 1,
                    )
                    for i in range(10)
                ],
            )
        return providers.EngineResult(
            name=spec.name, ok=True, ms=120,
            hits=[
                providers.Hit(
                    title="Rust borrow checker deep dive",
                    url="https://deep.example/borrow-checker",
                    snippet="Deep tier hit for rust borrow checker",
                    engine=spec.name, rank=1,
                ),
            ],
        )

    monkeypatch.setattr(app, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app.app)
    auth_mod = _fresh("auth")
    hdrs = {"Cookie": f"{auth_mod.COOKIE_NAME}={auth_mod.issue_token('admin')}"}

    # Non-verbatim fills the page on fast tier (brave only, valyu skipped)
    r_norm = client.get("/api/search?q=rust+borrow+checker&engines=brave,valyu&per=10", headers=hdrs)
    assert r_norm.status_code == 200
    assert seen == [("brave", False)]

    # Verbatim immediately after misses non-verbatim cache, forwards verbatim=True,
    # and triggers deep tier (valyu) because fast tier returned 0 verbatim survivors (< per)
    fast_verbatim_hits = []
    r_verb_thin = client.get("/api/search?q=rust+borrow+checker&engines=brave,valyu&per=10&verbatim=1", headers=hdrs)
    assert r_verb_thin.status_code == 200
    assert seen == [("brave", False), ("brave", True), ("valyu", True)]
    assert [x["url"] for x in r_verb_thin.json()["results"]] == ["https://deep.example/borrow-checker"]

    # When fast tier already fills the page for a verbatim query, deep tier is skipped
    seen.clear()
    fast_verbatim_hits = [
        providers.Hit(
            title=f"Rust borrow checker {i}",
            url=f"https://fast-{i}.example/post",
            snippet="Exact rust borrow checker notes",
            engine="brave", rank=i + 1,
        )
        for i in range(10)
    ]
    r_verb_full = client.get("/api/search?q=rust+borrow+checker&engines=brave,valyu&per=10&verbatim=1&nocache=1", headers=hdrs)
    assert r_verb_full.status_code == 200
    assert seen == [("brave", True)]
    assert len(r_verb_full.json()["results"]) == 10


def test_recency_and_website_order_web_and_news_with_pins_and_no_diversify(env):
    app = _fresh("app")
    from merge import MergedHit

    hits = [
        MergedHit(title="Old Docs 1", url="https://docs.python.org/old-1",
                  snippet="python asyncio create_task guide", engines=["brave"],
                  score=0.050, best_rank=1, published="30 days ago"),
        MergedHit(title="Undated High", url="https://alpha.example/undated-high",
                  snippet="python asyncio create_task overview", engines=["brave", "serper"],
                  score=0.060, best_rank=1, published=None),
        MergedHit(title="Newest Tutorial", url="https://pythontutorial.net/new",
                  snippet="python asyncio create_task tutorial", engines=["brave"],
                  score=0.020, best_rank=5, published="2 hours ago"),
        MergedHit(title="Mid Docs 2", url="https://docs.python.org/mid-2",
                  snippet="python asyncio create_task reference", engines=["brave"],
                  score=0.045, best_rank=2, published="3 days ago"),
        MergedHit(title="Third Docs 3", url="https://docs.python.org/third-3",
                  snippet="python asyncio create_task examples", engines=["brave"],
                  score=0.040, best_rank=3, published="10 days ago"),
        MergedHit(title="Undated Low", url="https://zeta.example/undated-low",
                  snippet="python asyncio create_task notes", engines=["brave"],
                  score=0.010, best_rank=8, published=None),
    ]

    # Recency order (Web): newest dated first, then undated in relevance order
    rec_web = app._rank_for_mode("web", hits, "python asyncio create_task", "v1", None, order="recency")
    rec_urls = [r.hit.url for r in rec_web]
    assert rec_urls[:4] == [
        "https://pythontutorial.net/new",
        "https://docs.python.org/mid-2",
        "https://docs.python.org/third-3",
        "https://docs.python.org/old-1",
    ]
    assert set(rec_urls[4:]) == {
        "https://alpha.example/undated-high",
        "https://zeta.example/undated-low",
    }
    assert rec_urls.index("https://alpha.example/undated-high") < rec_urls.index("https://zeta.example/undated-low")

    # Pinned domain stays on top during recency sort when personalized, overridden when user_rules={}
    pinned_rec = app._rank_for_mode(
        "web", hits, "python asyncio create_task", "v1", None,
        user_rules={"zeta.example": "pin"}, order="recency",
    )
    assert pinned_rec[0].hit.url == "https://zeta.example/undated-low"
    assert pinned_rec[1].hit.url == "https://pythontutorial.net/new"

    # Website order (Web): alphabetical by host, domain diversification disabled so all 3 docs.python.org stay together
    web_site = app._rank_for_mode("web", hits, "python asyncio create_task", "v1", None, order="website")
    site_hosts = [r.hit.domain for r in web_site]
    assert site_hosts == [
        "alpha.example",
        "docs.python.org",
        "docs.python.org",
        "docs.python.org",
        "pythontutorial.net",
        "zeta.example",
    ]

    # News mode recency and website sort
    rec_news = app._rank_for_mode("news", hits, "python asyncio create_task", "v1", None, order="recency")
    assert [r.hit.url for r in rec_news[:4]] == [
        "https://pythontutorial.net/new",
        "https://docs.python.org/mid-2",
        "https://docs.python.org/third-3",
        "https://docs.python.org/old-1",
    ]
    site_news = app._rank_for_mode("news", hits, "python asyncio create_task", "v1", None, order="website")
    assert [r.hit.domain for r in site_news] == sorted(r.hit.domain for r in site_news)


def test_order_and_verbatim_cache_reuse_api_and_serp_ui(env, monkeypatch):
    import re
    import providers

    app = _fresh("app")
    env.setenv("BRAVE_API_KEY", "test-key")
    app = _fresh("app")

    calls: list[tuple[str, str]] = []

    async def fake_run_engine(client, spec, query, fetch, env_map, timeout, opts,
                              mode="web", bypass_breaker=False):
        calls.append((spec.name, mode))
        return providers.EngineResult(
            name=spec.name, ok=True, ms=25,
            hits=[
                providers.Hit(
                    title="Coroutines and tasks",
                    url="https://docs.python.org/3/library/asyncio-task.html",
                    snippet="Use python asyncio create_task to schedule coroutines.",
                    engine=spec.name, rank=1, published="5 days ago",
                ),
                providers.Hit(
                    title="Asyncio overview",
                    url="https://pythontutorial.net/asyncio-overview",
                    snippet="Learn how async tasks work in Python.",
                    engine=spec.name, rank=2, published="1 hour ago",
                ),
                providers.Hit(
                    title="Deep dive into python asyncio create_task",
                    url="https://alpha.dev/create-task",
                    snippet="Exact match for python asyncio create_task here.",
                    engine=spec.name, rank=3, published="2 days ago",
                ),
            ],
        )

    monkeypatch.setattr(app, "run_engine", fake_run_engine)
    client = _SyncASGIClient(app.app)
    auth_mod = _fresh("auth")
    token = auth_mod.issue_token("admin")
    hdrs = {"Cookie": f"{auth_mod.COOKIE_NAME}={token}"}

    # 1. Cold search populates cache (1 upstream call)
    r1 = client.get("/api/search?q=python+asyncio+create_task&engines=brave", headers=hdrs)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["order"] == "relevance"
    assert d1["verbatim"] is False
    assert len(d1["results"]) == 3
    assert len(calls) == 1

    # 2. Switching to order=recency and order=website reuses cache with ZERO upstream calls
    r_rec = client.get("/api/search?q=python+asyncio+create_task&engines=brave&order=recency", headers=hdrs)
    assert r_rec.status_code == 200
    d_rec = r_rec.json()
    assert d_rec["order"] == "recency"
    assert d_rec["verbatim"] is False
    assert d_rec["cached_age_s"] is not None
    assert [x["url"] for x in d_rec["results"]] == [
        "https://pythontutorial.net/asyncio-overview",
        "https://alpha.dev/create-task",
        "https://docs.python.org/3/library/asyncio-task.html",
    ]
    assert len(calls) == 1

    r_site = client.get("/api/search?q=python+asyncio+create_task&engines=brave&order=website", headers=hdrs)
    assert r_site.status_code == 200
    d_site = r_site.json()
    assert d_site["order"] == "website"
    assert [x["url"] for x in d_site["results"]] == [
        "https://alpha.dev/create-task",
        "https://docs.python.org/3/library/asyncio-task.html",
        "https://pythontutorial.net/asyncio-overview",
    ]
    assert len(calls) == 1

    # 3. Toggling verbatim=1 uses an isolated cache key and runs upstream retrieval once
    r_verb = client.get("/api/search?q=python+asyncio+create_task&engines=brave&order=recency&verbatim=1", headers=hdrs)
    assert r_verb.status_code == 200
    d_verb = r_verb.json()
    assert d_verb["order"] == "recency"
    assert d_verb["verbatim"] is True
    assert [x["url"] for x in d_verb["results"]] == [
        "https://alpha.dev/create-task",
        "https://docs.python.org/3/library/asyncio-task.html",
    ]
    assert len(calls) == 2

    # 4. Web HTML SERP renders active Order & Verbatim controls and reuses the verbatim cache
    html_resp = client.get("/search?q=python+asyncio+create_task&engines=brave&order=recency&verbatim=1", headers=hdrs)
    assert html_resp.status_code == 200
    body = html_resp.text
    assert len(calls) == 2  # Still cached under verbatim key!
    assert '<details class="fdd is-active"><summary><span class="fdd-lbl">Order</span> <span class="fdd-val">Recency</span>' in body
    assert 'class="verb-toggle is-active" aria-pressed="true"' in body
    assert '<span>Verbatim: On</span>' in body
    # Search form hidden inputs preserve order & verbatim
    assert '<input type="hidden" name="order" value="recency">' in body
    assert '<input type="hidden" name="verbatim" value="1">' in body
    # News tab preserves order & verbatim; Images tab omits them
    assert 'tab=news&amp;order=recency&amp;verbatim=1' in body
    assert 'tab=images&amp;order=' not in body
    assert 'tab=images&amp;verbatim=' not in body
    # Pagination Next/Prev links preserve order & verbatim
    import render
    from merge import MergedHit
    paged_html = render.results_page(
        q="python asyncio create_task",
        hits=[MergedHit(title=f"R{i}", url=f"https://ex.test/{i}", snippet="python asyncio create_task",
                        engines=["brave"], score=1.0, best_rank=i) for i in range(10)],
        page=2, per=10, total_unique=30, elapsed=0.1,
        results=[providers.EngineResult("brave", True, ms=20)],
        engines_on={"brave"}, all_engines=[providers.BY_NAME["brave"]],
        time_range="any", ss="moderate", order="recency", verbatim=True,
    )
    prev_m = re.search(r'<a class="side" rel="prev" href="([^"]+)"', paged_html)
    next_m = re.search(r'<a class="side" rel="next" href="([^"]+)"', paged_html)
    assert prev_m is not None and "order=recency" in prev_m.group(1) and "verbatim=1" in prev_m.group(1)
    assert next_m is not None and "order=recency" in next_m.group(1) and "verbatim=1" in next_m.group(1)

    # 5. Images mode excludes Order & Verbatim controls
    img_resp = client.get("/search?q=python+asyncio+create_task&tab=images&engines=brave&order=recency&verbatim=1", headers=hdrs)
    assert img_resp.status_code == 200
    assert '<span class="fdd-lbl">Order</span>' not in img_resp.text
    assert 'class="verb-form"' not in img_resp.text

    # 6. Verbatim zero-match empty state offers Turn off Verbatim and quoted upstream retry
    r_empty = client.get("/search?q=unmatched_exact_phrase_xyz&engines=brave&verbatim=1", headers=hdrs)
    assert r_empty.status_code == 200
    empty_html = r_empty.text
    assert "No verbatim results for <b>unmatched_exact_phrase_xyz</b>." in empty_html
    assert "Turn off Verbatim" in empty_html
    assert 'Search &ldquo;unmatched_exact_phrase_xyz&rdquo; upstream' in empty_html
    assert "q=%22unmatched_exact_phrase_xyz%22" in empty_html


def test_search_rss_and_csv_serializers():
    import csv
    import io
    import xml.etree.ElementTree as ET
    from email.utils import parsedate_to_datetime
    from merge import MergedHit
    import render as rd

    hits = [
        MergedHit(
            title="Python & <XML> Guide\x00",
            url="https://example.com/py?a=1&b=2",
            snippet="Clean snippet\x0b with <tags> & details.",
            engines=["brave", "exa"],
            score=0.95,
            published="2026-05-10T14:30:00Z",
            source_name="Example News",
        ),
        MergedHit(
            title="=SUM(A1:A2)",
            url="https://evil.example/sheet",
            snippet="+cmd|' /C calc'!A0",
            engines=["serper"],
            score=0.5,
            published="2 hours ago",  # relative/non-RFC2822 -> omitted from <pubDate>
        ),
        MergedHit(
            title="-1+1",
            url="https://example.org/minus",
            snippet="@RISK\tcell",
            engines=["brave"],
            score=0.4,
            published="not-a-valid-date",
        ),
        MergedHit(
            title="\tTabTitle",
            url="https://example.net/tab",
            snippet="\rCRSnippet",
            engines=["brave"],
            score=0.3,
            published="Tue, 10 Nov 2026 11:00:00 GMT",
        ),
    ]

    xml_str = rd.search_rss_xml("python <test>", hits, link="https://trivet.local/search?q=python+%3Ctest%3E")
    root = ET.fromstring(xml_str)
    assert root.tag == "rss"
    assert root.attrib["version"] == "2.0"
    channel = root.find("channel")
    assert channel is not None
    assert channel.findtext("title") == "python <test> · trivet"
    assert channel.findtext("link") == "https://trivet.local/search?q=python+%3Ctest%3E"
    items = channel.findall("item")
    assert len(items) == 4
    assert items[0].findtext("title") == "Python & <XML> Guide"
    assert items[0].findtext("link") == "https://example.com/py?a=1&b=2"
    assert items[0].findtext("guid") == "https://example.com/py?a=1&b=2"
    assert "Found by Brave, Exa" in (items[0].findtext("description") or "")
    assert [c.text for c in items[0].findall("category")] == ["brave", "exa"]
    pub0 = items[0].findtext("pubDate")
    assert pub0 and parsedate_to_datetime(pub0).year == 2026
    # Unparseable/relative dates must be omitted instead of emitting malformed <pubDate>.
    assert items[1].find("pubDate") is None
    assert items[2].find("pubDate") is None
    pub3 = items[3].findtext("pubDate")
    assert pub3 and parsedate_to_datetime(pub3).year == 2026

    # Empty hit list produces a valid empty RSS <channel>.
    empty_xml = ET.fromstring(rd.search_rss_xml("nothing", []))
    assert empty_xml.find("channel") is not None
    assert empty_xml.find("channel").findall("item") == []

    # CSV header, row values, and formula-injection escaping for =, +, -, @, \t, \r.
    csv_str = rd.search_csv(hits)
    rows = list(csv.reader(io.StringIO(csv_str)))
    assert rows[0] == ["title", "url", "snippet", "engines", "published", "domain", "source"]
    assert len(rows) == 5
    assert rows[1][0] == "Python & <XML> Guide"
    assert rows[1][3] == "brave,exa"
    assert rows[1][5] == "example.com"
    assert rows[1][6] == "Example News"
    assert rows[2][0] == "'=SUM(A1:A2)"
    assert rows[2][2] == "'+cmd|' /C calc'!A0"
    assert rows[3][0] == "'-1+1"
    assert rows[3][2] == "'@RISK\tcell"
    assert rows[4][0] == "'\tTabTitle"
    assert rows[4][2] == "'\rCRSnippet"

    # Empty hit list produces header-only CSV.
    empty_rows = list(csv.reader(io.StringIO(rd.search_csv([]))))
    assert empty_rows == [["title", "url", "snippet", "engines", "published", "domain", "source"]]


def test_search_export_formats_and_serp_links(env, monkeypatch):
    import base64
    import csv
    import io
    import xml.etree.ElementTree as ET
    from merge import MergedHit
    from providers import EngineResult, Hit
    from ranking import Ranked

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"], app_mod.BY_NAME["exa"]]
    app_mod.ENV = {"BRAVE_API_KEY": "k1", "EXA_API_KEY": "k2"}
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    sample_hit = MergedHit(
        title="FastAPI Docs",
        url="https://fastapi.tiangolo.com/",
        snippet="FastAPI framework, high performance.",
        engines=["brave"],
        score=0.91,
        published="2026-04-01T00:00:00Z",
    )

    async def fake_search(q, chosen, page, per, ss, time_range, **kw):
        er = EngineResult(name="brave", ok=True, ms=42, hits=[
            Hit(title=sample_hit.title, url=sample_hit.url, snippet=sample_hit.snippet,
                engine="brave", rank=1, published=sample_hit.published)
        ])
        return {
            "results": [er],
            "merged": [sample_hit],
            "ranked": [Ranked(hit=sample_hit, score=sample_hit.score)],
            "reps": {},
            "user_rules": {},
            "blocked_count": 0,
            "window": [sample_hit],
            "elapsed": 0.05,
            "fetch": 1,
            "cached_age": None,
            "personalized": kw.get("personalized", True),
        }

    impressions_logged = []
    answers_called = []

    def fake_log_impression(*args, **kwargs):
        impressions_logged.append((args, kwargs))

    async def fake_answers_get(*args, **kwargs):
        answers_called.append((args, kwargs))
        raise AssertionError("answers.get should not be called for export formats")

    monkeypatch.setattr(app_mod, "search", fake_search)
    monkeypatch.setattr(app_mod.feedback, "log_impression", fake_log_impression)
    monkeypatch.setattr(app_mod.answers, "get", fake_answers_get)

    # Unknown format -> HTTP 400.
    bad = client.get("/search?q=fastapi&format=xml", headers=hdrs)
    assert bad.status_code == 400

    # RSS format -> valid RSS 2.0 XML, proper media type, no impression/answer calls.
    rss = client.get("/search?q=fastapi&format=rss&answer=1", headers=hdrs)
    assert rss.status_code == 200
    assert rss.headers["content-type"].startswith("application/rss+xml")
    rss_root = ET.fromstring(rss.text)
    items = rss_root.findall("./channel/item")
    assert len(items) == 1
    assert items[0].findtext("title") == "FastAPI Docs"
    assert "token=" not in (rss_root.findtext("./channel/link") or "")

    # CSV format -> attachment download, proper media type, valid rows.
    csv_resp = client.get("/search?q=fastapi&format=csv&answer=1", headers=hdrs)
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    assert 'filename="trivet-results.csv"' in csv_resp.headers["content-disposition"]
    csv_rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert csv_rows[0] == ["title", "url", "snippet", "engines", "published", "domain", "source"]
    assert csv_rows[1][0] == "FastAPI Docs"
    assert csv_rows[1][1] == "https://fastapi.tiangolo.com/"

    # JSON format -> parity with /api/search structured result rows.
    json_resp = client.get("/search?q=fastapi&format=json&answer=1", headers=hdrs)
    api_resp = client.get("/api/search?q=fastapi", headers=hdrs)
    assert json_resp.status_code == 200
    assert api_resp.status_code == 200
    j_body = json_resp.json()
    a_body = api_resp.json()
    assert j_body["query"] == a_body["query"] == "fastapi"
    assert j_body["results"] == a_body["results"]
    assert j_body["results"][0]["title"] == "FastAPI Docs"

    # Non-HTML exports did not log impressions or trigger quick answers.
    assert impressions_logged == []
    assert answers_called == []

    # Edge cases: empty query, bang query, and instant-only query return valid empty RSS/CSV without redirecting.
    for edge_q in ("", "!w+fastapi", "2%2B2"):
        r_rss = client.get(f"/search?q={edge_q}&format=rss", headers=hdrs)
        assert r_rss.status_code == 200
        assert ET.fromstring(r_rss.text).findall("./channel/item") == []
        r_csv = client.get(f"/search?q={edge_q}&format=csv", headers=hdrs)
        assert r_csv.status_code == 200
        assert list(csv.reader(io.StringIO(r_csv.text))) == [
            ["title", "url", "snippet", "engines", "published", "domain", "source"]
        ]

    # HTML SERP includes RSS autodiscovery <link> and RSS/CSV/JSON export links preserving active filters.
    html_resp = client.get(
        "/search?q=fastapi&tab=news&time=week&ss=strict&engines=brave&per=20&personalized=0",
        headers=hdrs,
    )
    assert html_resp.status_code == 200
    assert 'rel="alternate" type="application/rss+xml"' in html_resp.text
    assert 'title="Export as RSS"' in html_resp.text
    assert 'title="Export as CSV"' in html_resp.text
    assert 'title="Export as JSON"' in html_resp.text
    for expected_param in ("q=fastapi", "tab=news", "time=week", "ss=strict", "engines=brave", "per=20", "personalized=0"):
        assert expected_param in html_resp.text
    assert "format=rss" in html_resp.text
    assert "format=csv" in html_resp.text
    assert "format=json" in html_resp.text


def test_search_rss_feed_token_auth_and_revocation(env, monkeypatch):
    import base64
    import re
    import xml.etree.ElementTree as ET
    from merge import MergedHit
    from providers import EngineResult, Hit
    from ranking import Ranked

    app_mod = _fresh("app")
    app_mod._RECENT.clear()
    app_mod.ENGINES = [app_mod.BY_NAME["brave"]]
    app_mod.ENV = {"BRAVE_API_KEY": "k1"}
    client = _SyncASGIClient(app_mod.app)
    hdrs = {"Authorization": "Basic " + base64.b64encode(b"admin:hunter2").decode()}

    sample_hit = MergedHit(
        title="Trivet RSS Item",
        url="https://example.com/rss-item",
        snippet="Scoped feed token test.",
        engines=["brave"],
        score=0.88,
    )

    async def fake_search(q, chosen, page, per, ss, time_range, **kw):
        er = EngineResult(name="brave", ok=True, ms=15, hits=[
            Hit(title=sample_hit.title, url=sample_hit.url, snippet=sample_hit.snippet, engine="brave", rank=1)
        ])
        return {
            "results": [er], "merged": [sample_hit],
            "ranked": [Ranked(hit=sample_hit, score=sample_hit.score)],
            "reps": {}, "user_rules": {}, "blocked_count": 0,
            "window": [sample_hit], "elapsed": 0.02, "fetch": 1,
            "cached_age": None, "personalized": True,
        }

    monkeypatch.setattr(app_mod, "search", fake_search)

    ftok = app_mod.auth.feed_token()
    stok = app_mod.auth.suggest_token()
    assert ftok and stok and ftok != stok
    assert app_mod.auth.verify_feed_token(ftok)
    assert not app_mod.auth.verify_feed_token(stok)
    assert not app_mod.auth.verify_suggest_token(ftok)

    # Protected instance blocks unauthenticated/bad/suggest tokens on /search?format=rss.
    for blocked_url in (
        "/search?q=trivet&format=rss",
        "/search?q=trivet&format=rss&token=bad",
        f"/search?q=trivet&format=rss&token={stok}",
    ):
        resp = client.get(blocked_url, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"].startswith("/login")

    # Valid feed_token allows GET /search?format=rss only (not csv, json, or html).
    ok_rss = client.get(f"/search?q=trivet&format=rss&token={ftok}", follow_redirects=False)
    assert ok_rss.status_code == 200
    assert ok_rss.headers["content-type"].startswith("application/rss+xml")
    assert ET.fromstring(ok_rss.text).findtext("./channel/item/title") == "Trivet RSS Item"
    for other_url in (
        f"/search?q=trivet&format=csv&token={ftok}",
        f"/search?q=trivet&format=json&token={ftok}",
        f"/search?q=trivet&token={ftok}",
    ):
        resp = client.get(other_url, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"].startswith("/login")

    # Authenticated HTML SERP embeds token= in RSS URLs only, not CSV/JSON URLs.
    page = client.get("/search?q=trivet", headers=hdrs)
    assert page.status_code == 200
    alt_match = re.search(r'<link rel="alternate" type="application/rss\+xml"[^>]+href="([^"]+)"', page.text)
    assert alt_match and f"token={ftok}" in alt_match.group(1)
    rss_href = re.search(r'<a href="([^"]+)" title="Export as RSS">', page.text)
    csv_href = re.search(r'<a href="([^"]+)" title="Export as CSV">', page.text)
    json_href = re.search(r'<a href="([^"]+)" title="Export as JSON">', page.text)
    assert rss_href and f"token={ftok}" in rss_href.group(1)
    assert csv_href and "token=" not in csv_href.group(1)
    assert json_href and "token=" not in json_href.group(1)

    # Epoch bump revokes older feed tokens.
    env.setenv("TRIVET_SESSION_EPOCH", "1")
    revoked = client.get(f"/search?q=trivet&format=rss&token={ftok}", follow_redirects=False)
    assert revoked.status_code == 303
    assert revoked.headers["location"].startswith("/login")

    # When auth is disabled, rendered RSS URLs omit token=.
    monkeypatch.setattr(app_mod, "AUTH_USER", "")
    monkeypatch.setattr(app_mod, "AUTH_PASS", "")
    open_page = client.get("/search?q=trivet")
    assert open_page.status_code == 200
    open_rss = re.search(r'<a href="([^"]+)" title="Export as RSS">', open_page.text)
    assert open_rss and "token=" not in open_rss.group(1)

