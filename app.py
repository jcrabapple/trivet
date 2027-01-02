#!/usr/bin/env python3
"""trivet — a human search engine over agentic search indexes.

Run:
    env -u PYTHONPATH python3 app.py --port 8952
CLI:
    env -u PYTHONPATH python3 app.py --cli "query"
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from typing import Annotated, Any, Callable
from urllib.parse import quote, urlencode, urlsplit

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

import answers
import auth
import bangs
import cache
import capsules
import domains
import feedback
import hosts
import instant
import prefs_store
import providers
import query_parser
import ranking
import reputation
import smallweb
import stats
import suggest
import render
import secrets_store
import thumb_proxy
from merge import MergedHit, engine_consensus, merge
from providers import (BY_NAME, DEFAULT_ENGINES, SPECS, EngineResult, QueryOpts,
                       available, key_for, load_env, load_env_with_sources,
                       parse_age_hours, parse_duration_seconds, run_engine)

PER_CHOICES = (10, 20, 30)
IMAGE_PER_DEFAULT = 24
IMAGE_PER_CHOICES = (10, 20, 24, 30, 48)
VIDEO_PER_DEFAULT = 18
VIDEO_PER_CHOICES = (10, 12, 18, 20, 24, 30, 36)
ENGINE_TIMEOUT = 4.0   # cap so one slow engine cannot hold the page past ~4s
COOKIE_MAX_AGE = 60 * 60 * 24 * 365
PREFS_TS_COOKIE = "tv_prefs_ts"

# Populate unset TRIVET_* variables from ~/.config/trivet/trivet.env and .env
# before reading credentials or secrets (no-op under pytest).
providers.load_dotenv_into_environ()

# Optional HTTP Basic auth, set by the systemd EnvironmentFile or .env. This engine spends
# real money per query, so an exposed instance must not be anonymous. Unset = open,
# which is only appropriate for localhost.
AUTH_USER = os.environ.get("TRIVET_USER", "")
AUTH_PASS = os.environ.get("TRIVET_PASS", "")
PUBLIC_PATHS = {"/healthz", "/favicon.svg", "/opensearch.xml", "/login", "/logout"}

# Filled in by __main__ so request handling can tell a local development instance
# apart from one exposed on an interface. Localhost is the only place where
# running without credentials is defensible. Defaults to "" so ASGI launches
# fail closed unless credentials or an explicit loopback TRIVET_BIND_HOST are set.
BIND_HOST = os.environ.get("TRIVET_BIND_HOST", "")
_AUTH_CHECKED = False


def _loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


def _check_auth_config(host: str) -> None:
    """Fail at startup rather than open at runtime.

    Two ways this used to go wrong quietly: half the pair set (leaving the app
    wide open), and no credentials at all on a non-loopback bind.
    """
    if bool(AUTH_USER) != bool(AUTH_PASS):
        raise SystemExit(
            "Set both TRIVET_USER and TRIVET_PASS, or neither: a half-configured "
            "credential pair would leave the instance open.")
    if not (AUTH_USER and AUTH_PASS):
        if not _loopback(host):
            host_label = host.strip() or "<unspecified>"
            raise SystemExit(
                f"Refusing to bind {host_label} with no credentials. Every search spends "
                "the operator's API budget. Set TRIVET_USER and TRIVET_PASS.")
        print("WARNING: authentication disabled, bound to loopback only",
              file=sys.stderr, flush=True)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    if not _AUTH_CHECKED:
        try:
            _check_auth_config(BIND_HOST)
        except SystemExit as exc:
            raise RuntimeError(str(exc)) from exc
    yield


from _version import __version__   # noqa: E402  (kept next to the app for brevity)

app = FastAPI(title="trivet", version=__version__, docs_url="/api/docs", lifespan=_lifespan)


def _refresh_datasets() -> None:
    for mod in (smallweb, bangs):
        try:
            mod.ensure()
        except Exception:  # noqa: BLE001 - datasets are optional enrichment
            pass


threading.Thread(target=_refresh_datasets, daemon=True).start()

try:
    secrets_store.migrate()
except Exception:  # noqa: BLE001 - migration is best-effort at startup
    pass

ENV = load_env()
ENGINES = available(ENV)


def _reload_engines() -> None:
    """Re-derive the engine list after a key is added or removed, so a new engine
    shows up without restarting the service."""
    global ENV, ENGINES
    providers.breaker_reset()
    ENV = load_env()
    ENGINES = available(ENV)
# One pooled client for the process: per-request clients pay a TLS handshake to
# every engine, which dominated query latency (~2s for three sub-second engines).
CLIENT = httpx.AsyncClient(
    timeout=15.0, headers={"User-Agent": "trivet/0.2 (+local)"},
    # No keep-alive reuse: an engine that closes an idle socket leaves httpx
    # holding a dead connection, and the next search stalls until that socket
    # errors (measured 2-4s on Exa). A fresh TLS handshake costs ~150ms and is
    # predictable, which matters more than the handshake for a search page.
    limits=httpx.Limits(max_connections=32, max_keepalive_connections=0))


def _basic_ok(header: str) -> bool:
    if header[:6].lower() != "basic ":
        return False
    try:
        user, _, pw = base64.b64decode(header[6:]).decode("utf-8").partition(":")
    except (binascii.Error, UnicodeDecodeError):
        return False
    return hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pw, AUTH_PASS)


@app.middleware("http")
async def reconcile_prefs_cookies(request: Request, call_next):
    """Refresh stale tv_* cookies when SQLite preferences supersede them."""
    response = await call_next(request)
    _reconcile_prefs_cookies(request, response)
    return response


@app.middleware("http")
async def require_auth(request: Request, call_next):
    """Cookie session first, then Basic auth for scripts, then a redirect to /login.

    API paths keep returning 401 rather than a redirect: a client posting a click
    beacon should get a clean failure, not an HTML login page.
    """
    path = request.url.path
    if not (AUTH_USER and AUTH_PASS) or path in PUBLIC_PATHS or path.startswith("/static/"):
        return await call_next(request)
    sess_user = auth.verify_token(_session(request))
    if sess_user is not None and hmac.compare_digest(sess_user, AUTH_USER):
        return await call_next(request)
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr:
        ip = _client_ip(request)
        if auth.blocked(ip):
            if path.startswith("/api/"):
                return JSONResponse({"ok": False, "error": "too many auth attempts"},
                                    status_code=429, headers={"Retry-After": "900"})
            return HTMLResponse(
                render.login("/", "Too many attempts. Wait 15 minutes.",
                             theme=_cookie(request, "theme"),
                             session_days=auth.session_days()),
                status_code=429, headers={"Retry-After": "900"})
        if _basic_ok(auth_hdr):
            auth.clear_failures(ip)
            return await call_next(request)
        auth.record_failure(ip)
    if path == "/api/suggest" and auth.verify_suggest_token(request.query_params.get("token", "")):
        return await call_next(request)
    if (path == "/search" and request.method == "GET"
            and request.query_params.get("format", "").strip().lower() == "rss"
            and auth.verify_feed_token(request.query_params.get("token", ""))):
        return await call_next(request)
    if path.startswith("/api/"):
        return JSONResponse({"ok": False, "error": "auth required"}, status_code=401)
    nxt = quote(path + (("?" + request.url.query) if request.url.query else ""))
    return RedirectResponse(f"/login?next={nxt}", status_code=303)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Registered after require_auth, so it also wraps redirects and 401s.

    The page loads self-hosted content-hashed static CSS/JS plus small page-specific
    inline styles and confirmation handlers, and loads nothing external.
    """
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response


# ------------------------------------------------------------------ helpers
def _parse_prefs_ts(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    return val


def _synced_prefs(request: Request) -> tuple[dict[str, str], float | None]:
    cached = getattr(request.state, "_synced_prefs", None)
    if cached is None:
        try:
            cached = prefs_store.load_with_timestamp(AUTH_USER or "default")
        except sqlite3.Error:
            cached = ({}, None)
        request.state._synced_prefs = cached
    return cached


def _sqlite_supersedes_cookies(request: Request, sqlite_ts: float | None) -> bool:
    if sqlite_ts is None:
        return False
    cookie_ts = _parse_prefs_ts(request.cookies.get(PREFS_TS_COOKIE))
    return cookie_ts is None or sqlite_ts > cookie_ts


def _has_local_pref_cookies(request: Request) -> bool:
    if PREFS_TS_COOKIE in request.cookies:
        return True
    for k in prefs_store.ALLOWED_KEYS:
        if f"tv_{k}" in request.cookies or f"ms_{k}" in request.cookies:
            return True
    return False


def _set_prefs_cookies(resp: Response, request: Request, vals: dict[str, str],
                       ts: float | None) -> None:
    secure_cookie = _is_https(request)
    for k, v in vals.items():
        resp.set_cookie(f"tv_{k}", v, max_age=COOKIE_MAX_AGE,
                        httponly=True, samesite="lax", secure=secure_cookie, path="/")
        resp.delete_cookie(f"ms_{k}", path="/")
    if ts is not None:
        resp.set_cookie(PREFS_TS_COOKIE, repr(ts), max_age=COOKIE_MAX_AGE,
                        httponly=True, samesite="lax", secure=secure_cookie, path="/")


def _reconcile_prefs_cookies(request: Request, response: Response) -> None:
    if getattr(request.state, "_prefs_applied", False):
        return
    path = request.url.path
    if path in PUBLIC_PATHS or path.startswith("/static/"):
        return
    cached = getattr(request.state, "_synced_prefs", None)
    if cached is None:
        return
    synced, sqlite_ts = cached
    if not synced or not _sqlite_supersedes_cookies(request, sqlite_ts):
        return
    if not _has_local_pref_cookies(request):
        return
    _set_prefs_cookies(response, request, synced, sqlite_ts)


def _cookie(request: Request, name: str, default: str = "") -> str:
    """Resolve preferences SQLite-first when newer than tv_prefs_ts, else tv_* -> ms_* -> SQLite -> default."""
    synced, sqlite_ts = _synced_prefs(request)
    if _sqlite_supersedes_cookies(request, sqlite_ts) and name in synced:
        synced_val = synced[name]
        if synced_val != "" or name == "theme":
            return synced_val
        return default
    val = request.cookies.get(f"tv_{name}")
    if val is not None:
        if val != "" or name == "theme":
            return val
    legacy = request.cookies.get(f"ms_{name}")
    if legacy is not None and legacy != "":
        return legacy
    synced_val = synced.get(name)
    if synced_val is not None:
        if synced_val != "" or name == "theme":
            return synced_val
    return default


def _affinity_enabled(request: Request) -> bool:
    return _cookie(request, "affinity", "0") == "1"


def _serper_available() -> bool:
    """Whether Google (Serper) autocomplete is configured."""
    return any(s.name == "serper" for s in ENGINES)


def _brave_available() -> bool:
    """Whether Brave autosuggest is configured."""
    return any(s.name == "brave" for s in ENGINES)


def _suggest_providers() -> list[str]:
    out: list[str] = ["ddg"]
    if _serper_available():
        out.append("serper")
    if _brave_available():
        out.append("brave")
    return out


def _suggest_engine(request: Request) -> str:
    pref = _cookie(request, "suggest_engine", "auto")
    if pref == "local":
        return "local"
    avail = _suggest_providers()
    if pref in avail:
        return pref
    return "ddg"


def _suggest_enabled(request: Request) -> bool:
    pref = _cookie(request, "suggest_engine", "auto")
    if pref == "local":
        return _cookie(request, "suggest", "1") == "1"
    return bool(_suggest_providers()) and _cookie(request, "suggest", "1") == "1"


def _answer_specs() -> list:
    return answers.available(ENGINES)


def _answer_engine(request: Request) -> str:
    """A stored selection is valid only while that provider remains configured."""
    specs = _answer_specs()
    configured = {s.name for s in specs}
    stored = _cookie(request, "answer_engine")
    if stored:
        return stored if stored in configured else ""
    if "exa" in configured:
        return "exa"
    return specs[0].name if specs else ""


def _ondemand_answer_engine(request: Request, explicit: str = "") -> str:
    """Resolve an answer provider for explicit user-clicked quick answers."""
    specs = _answer_specs()
    configured = {s.name for s in specs}
    if explicit:
        return explicit if explicit in configured else ""
    chosen = _answer_engine(request)
    if chosen:
        return chosen
    return specs[0].name if specs else ""


def _auth_enabled() -> bool:
    return bool(AUTH_USER and AUTH_PASS)


def _has_keyed_engine() -> bool:
    return providers.has_configured_keys(ENV)


def _is_authenticated_request(request: Request) -> bool:
    if not _auth_enabled():
        return True
    sess_user = auth.verify_token(_session(request))
    if sess_user is not None and hmac.compare_digest(sess_user, AUTH_USER):
        return True
    auth_hdr = request.headers.get("authorization", "")
    return bool(auth_hdr and _basic_ok(auth_hdr))


QUICK_BANG = re.compile(r"(?:^|\s)!quick(?=\s|$)", re.I)


def _strip_quick_bang(query: str) -> tuple[str, bool]:
    cleaned, count = QUICK_BANG.subn(" ", query)
    if not count:
        return query, False
    return " ".join(cleaned.split()).strip(), True


def _sanitize_citations(citations: list) -> list[dict[str, Any]]:
    out = []
    for c in citations:
        d = asdict(c)
        href = render._safe_href(d.get("url", ""))
        d["url"] = "" if href == "#" else href
        out.append(d)
    return out


def _answer_enabled(request: Request) -> bool:
    # On-demand Quick Answer is available whenever a provider is configured unless turned off.
    return bool(_answer_engine(request)) and _cookie(request, "answer", "1") == "1"


def _answer_auto(request: Request) -> bool:
    # Automatic trailing '?' invocation is controlled independently; preserve legacy tv_answer=1 behavior.
    if not _answer_enabled(request):
        return False
    raw = _cookie(request, "answer_auto", "")
    if raw in ("0", "1"):
        return raw == "1"
    return _cookie(request, "answer", "") == "1"


def _answer_wanted(request: Request, query: str, mode: str, page: int) -> bool:
    return (mode == "web" and page == 1 and _answer_auto(request)
            and answers.triggered(query))


_TRUSTED_PROXIES = {"127.0.0.1", "::1"}


def _client_ip(request: Request) -> str:
    """Bucket key for throttling and failure counting.

    A forwarding header is only believed when the immediate peer is the local
    proxy. Trusting it unconditionally let a client mint a new bucket per request
    (throttle bypass) or share one with everybody (global lockout).
    """
    peer = request.client.host if request.client else "unknown"
    if peer in _TRUSTED_PROXIES:
        forwarded = (request.headers.get("cf-connecting-ip")
                     or request.headers.get("x-forwarded-for", "").split(",")[0].strip())
        if forwarded:
            return forwarded
    return peer


# --- search rate limit: every query costs money at a vendor ------------------
_RECENT: dict[str, list[float]] = {}
RATE_LIMIT, RATE_WINDOW = 40, 60.0


def _rate_ok(bucket: str, limit: int = RATE_LIMIT) -> bool:
    now = time.time()
    hits = _RECENT.get(bucket, [])
    hits = [t for t in hits if now - t < RATE_WINDOW]
    if len(hits) >= limit:
        _RECENT[bucket] = hits
        return False
    hits.append(now)
    _RECENT[bucket] = hits
    if len(_RECENT) > 2000:            # keep the dict from growing without bound
        for key in [k for k, v in _RECENT.items() if not v or now - v[-1] > RATE_WINDOW]:
            _RECENT.pop(key, None)
    return True


_LOCAL_CSRF_COOKIE = "tv_csrf"
_LOCAL_CSRF_SECRET = secrets.token_bytes(32)


def _local_csrf_enabled() -> bool:
    return not _auth_enabled() and _loopback(BIND_HOST)


_DOMAIN_FLASH_COOKIE = "tv_dflash"
_DOMAIN_FLASH_TTL = 60


def _domain_flash_key() -> bytes:
    sec = auth.session_secret()
    return (b"trivet-domain-flash-v1:" + sec.encode()) if sec else (b"trivet-domain-flash-v1:" + _LOCAL_CSRF_SECRET)


def _encode_domain_flash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body["exp"] = int(time.time()) + _DOMAIN_FLASH_TTL
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    blob = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_domain_flash_key(), raw, "sha256").hexdigest()[:32]
    return f"{blob}.{sig}"


def _decode_domain_flash(cookie_val: str) -> dict[str, Any] | None:
    if not cookie_val or "." not in cookie_val or len(cookie_val) > 2048:
        return None
    blob, _, sig = cookie_val.rpartition(".")
    if not blob or not sig:
        return None
    try:
        padded = blob + "=" * (-len(blob) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError, binascii.Error):
        return None
    expected = hmac.new(_domain_flash_key(), raw, "sha256").hexdigest()[:32]
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    exp = data.get("exp")
    if not isinstance(exp, (int, float)) or exp < time.time():
        return None
    dom = data.get("d")
    act = data.get("a")
    if not isinstance(dom, str) or not dom or not isinstance(act, str):
        return None
    return {
        "domain": dom,
        "action": act,
        "prev_action": str(data.get("pa", "") or ""),
        "prev_note": str(data.get("pn", "") or "")[:160],
        "undo": bool(data.get("u", False)),
    }


def _sign_local_csrf(nonce: str) -> str:
    sec = auth.session_secret()
    key = (b"trivet-local-csrf:" + sec.encode()) if sec else _LOCAL_CSRF_SECRET
    return hmac.new(key, f"tv-csrf:{nonce}".encode(), "sha256").hexdigest()[:32]


def _issue_local_csrf() -> str:
    nonce = secrets.token_urlsafe(24)
    return f"{nonce}.{_sign_local_csrf(nonce)}"


def _verify_local_csrf(cookie_val: str) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    nonce, _, sig = cookie_val.rpartition(".")
    if not nonce or not sig:
        return False
    return hmac.compare_digest(_sign_local_csrf(nonce), sig)


def _csrf_token_for(tok: str) -> str:
    return hmac.new(tok.encode(), b"trivet-csrf", "sha256").hexdigest()[:24]


def _same_origin(request: Request) -> bool:
    """Verify Origin or Referer matches this server when supplied by the client."""
    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()
    if not origin and not referer:
        return True
    candidate = origin or referer
    if candidate.lower() == "null":
        return False
    req_host = (request.headers.get("host") or request.url.netloc or "").strip().lower()
    req_scheme = "https" if _is_https(request) else "http"
    parts = urlsplit(candidate)
    return (bool(parts.scheme and parts.netloc)
            and parts.scheme.lower() == req_scheme
            and parts.netloc.lower() == req_host)


def _csrf(request: Request) -> str:
    """Token bound to the session, or a signed loopback cookie in local no-auth mode."""
    if _auth_enabled():
        tok = _session(request)
        if not tok:
            return ""
        return _csrf_token_for(tok)
    if _local_csrf_enabled():
        tok = request.cookies.get(_LOCAL_CSRF_COOKIE, "")
        if _verify_local_csrf(tok):
            return _csrf_token_for(tok)
    return ""


def _form_csrf(request: Request) -> str:
    """CSRF token for settings/domain forms (session cookie, Basic auth, or loopback)."""
    tok = _csrf(request)
    if tok:
        return tok
    if (AUTH_USER and AUTH_PASS) and _basic_ok(request.headers.get("authorization", "")):
        sec = auth.session_secret()
        if sec:
            msg = f"trivet-csrf-basic:{AUTH_USER}:{AUTH_PASS}".encode()
            return hmac.new(sec.encode(), msg, "sha256").hexdigest()[:24]
    if not (AUTH_USER and AUTH_PASS) and _loopback(BIND_HOST):
        sec = auth.session_secret()
        if sec:
            return hmac.new(sec.encode(), b"trivet-csrf-local", "sha256").hexdigest()[:24]
    return ""


def _is_https(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    if peer in _TRUSTED_PROXIES:
        fwd = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if fwd in ("http", "https"):
            return fwd == "https"
    return request.url.scheme == "https"


def _form_csrf_ok(request: Request, submitted: str) -> bool:
    if not (AUTH_USER and AUTH_PASS) and not _loopback(BIND_HOST):
        return False
    expected = _form_csrf(request)
    return bool(expected and submitted and hmac.compare_digest(submitted, expected))


def _redirect_status(path: str, param: str, message: str) -> RedirectResponse:
    sep = "&" if "?" in path else "?"
    return RedirectResponse(f"{path}{sep}{param}={quote(message)}", status_code=303)


async def _str_form(request: Request) -> dict[str, str]:
    return {k: v for k, v in (await request.form()).items() if isinstance(v, str)}


def _csrf_failure(request: Request, submitted: str, error_path: str) -> RedirectResponse | None:
    if _form_csrf_ok(request, submitted):
        return None
    return _redirect_status(error_path, "error", "Bad or expired form token.")


def _session(request: Request) -> str:
    return (request.cookies.get(auth.COOKIE_NAME)
            or request.cookies.get("ms_session", ""))


def _pick_engines(request: Request, raw: str | None,
                  pool: list | None = None) -> list[str]:
    specs = pool if pool is not None else ENGINES
    valid = {s.name for s in specs}
    raw_list = request.query_params.getlist("engines")
    if raw_list:
        chosen: list[str] = []
        for item in raw_list:
            for e in item.split(","):
                e = e.strip()
                if e in valid and e not in chosen:
                    chosen.append(e)
    elif raw is not None:
        chosen = [e for e in raw.split(",") if e in valid]
    else:
        stored = _cookie(request, "engines")
        chosen = [e for e in stored.split(",") if e in valid] if stored else []
    if not chosen:
        chosen = [e for e in DEFAULT_ENGINES if e in valid] or [s.name for s in specs]
    return chosen


def _prefs(request: Request, ss: str | None, per: int | None,
           time_range: str | None) -> tuple[str, int, str]:
    ss = ss or _cookie(request, "ss", "moderate")
    if ss not in ("off", "moderate", "strict"):
        ss = "moderate"
    if not per:
        try:
            per = int(_cookie(request, "per", "10") or 10)
        except ValueError:
            per = 10
    if per not in PER_CHOICES:
        per = 10
    time_range = time_range or _cookie(request, "time", "any")
    if time_range not in ("any", "day", "week", "month", "year"):
        time_range = "any"
    return ss, per, time_range


CACHE_VERSION = 6   # 6 = engines carry hit_count and payload carries precomputed consensus


def _engine_hit_count(r: EngineResult) -> int:
    return r.hit_count if r.hit_count is not None else len(r.hits)


def _pool_for(mode: str) -> list:
    if mode == "images":
        return [s for s in ENGINES if s.image_fn is not None]
    if mode == "news":
        return [s for s in ENGINES if s.news_fn is not None]
    if mode == "videos":
        return [s for s in ENGINES if s.video_fn is not None]
    return ENGINES


def _from_cache(payload: dict, mode: str = "web") -> tuple[list, list, dict[str, float]] | None:
    if payload.get("v") != CACHE_VERSION:
        return None                      # older row shape: treat as a miss
    merged = [MergedHit(**h) for h in payload["merged"]]
    raw_consensus = payload.get("consensus")
    consensus = (
        {str(k): float(v) for k, v in raw_consensus.items()}
        if isinstance(raw_consensus, dict) else {}
    )
    engines = []
    for e in payload["engines"]:
        ok = bool(e["ok"])
        skipped = bool(e.get("skipped", False))
        err = e.get("error")
        cooldown_s = e.get("cooldown_s")
        if not ok and (skipped or str(err or "").startswith("cooldown (") or (cooldown_s is not None and cooldown_s > 0)):
            st = providers.breaker_status(e["name"], mode=mode)
            if st is None:
                return None  # paused engine recovered, reloaded, or expired
            cooldown_s = float(st["remaining_s"])
            mins = max(1, (int(cooldown_s) + 59) // 60)
            err = f"cooldown ({mins}m left · {st['reason']})"
            skipped = True
        engines.append(EngineResult(
            name=e["name"], ok=ok, ms=e["ms"], error=err,
            cost_usd=e.get("cost_usd"), skipped=skipped,
            cooldown_s=cooldown_s,
            hit_count=int(e.get("hit_count", 0)),
        ))
    return merged, engines, consensus


async def _run_specs(specs, query, fetch, opts, results_out, mode: str = "web",
                     bypass_breaker: bool = False):
    coros = []
    for s in specs:
        timeout = 10.0 if s.tier == "deep" else ENGINE_TIMEOUT
        if bypass_breaker:
            coros.append(run_engine(CLIENT, s, query, fetch, ENV, timeout, opts,
                                    mode=mode, bypass_breaker=True))
        else:
            coros.append(run_engine(CLIENT, s, query, fetch, ENV, timeout, opts,
                                    mode=mode))
    return await asyncio.gather(*coros)


MAX_QUERY = 512


def _count_blocked(merged: list, user_rules: dict[str, str],
                   capsule: capsules.Capsule | None = None,
                   parsed: query_parser.ParsedQuery | None = None,
                   img_size: str = "",
                   duration: str = "",
                   mode: str = "web") -> int:
    if not user_rules:
        return 0
    hit_filter: Callable[[Any], bool] | None = None
    if img_size or duration:
        def _media_ok(h: Any) -> bool:
            if img_size and not _img_size_ok(h, img_size):
                return False
            if duration and not _video_duration_ok(h, duration):
                return False
            return True
        hit_filter = _media_ok
    candidates = ranking.filter_hits(
        merged,
        capsule=capsule,
        parsed_query=parsed,
        use_published=(mode != "images"),
        hit_filter=hit_filter,
    )
    n = 0
    for h in candidates:
        host = ranking.host_of(h.url) or hosts.normalize_host(getattr(h, "domain", ""))
        matched = domains.match_rule(host, user_rules)
        if matched and matched[1] == "block":
            n += 1
    return n


IMAGE_SIZE_CHOICES = ("", "large", "wide", "portrait", "square")
VIDEO_DURATION_CHOICES = ("", "short", "medium", "long")
ORDER_CHOICES = ("relevance", "recency", "website")


def _video_duration_ok(h: MergedHit, duration_filter: str) -> bool:
    if not duration_filter:
        return True
    secs = parse_duration_seconds(getattr(h, "duration", ""))
    if secs is None:
        return False
    if duration_filter == "short":
        return secs < 300
    if duration_filter == "medium":
        return 300 <= secs <= 1200
    if duration_filter == "long":
        return secs > 1200
    return True


def _img_size_ok(h: MergedHit, size_filter: str) -> bool:
    if not size_filter:
        return True
    w, ht = int(h.width or 0), int(h.height or 0)
    if w <= 0 or ht <= 0:
        return False
    if size_filter == "large":
        return max(w, ht) >= 1000
    if size_filter == "wide":
        return w >= ht * 1.2
    if size_filter == "portrait":
        return ht >= w * 1.2
    if size_filter == "square":
        ratio = w / ht
        return 0.85 <= ratio <= 1.18
    return True


async def search(query: str, engine_names: list[str], page: int, per: int,
                 ss: str, time_range: str, use_cache: bool = True,
                 ranker: str = "v1", deep_policy: str = "auto",
                 mode: str = "web",
                 capsule: capsules.Capsule | None = None,
                 use_affinity: bool = False,
                 img_size: str = "",
                 duration: str = "",
                 bypass_breaker: bool = False,
                 personalized: bool = True,
                 order: str = "relevance",
                 verbatim: bool = False) -> dict[str, Any]:
    query = query[:MAX_QUERY]
    sort_order = order if (mode != "images" and order in ORDER_CHOICES) else "relevance"
    verbatim_on = bool(verbatim) and mode != "images"
    parsed = query_parser.parse(query, verbatim=verbatim_on)
    active_cap = capsule if mode == "web" else None
    specs = [BY_NAME[n] for n in engine_names if n in BY_NAME]
    cap = 60 if mode == "images" else 50
    min_fetch = active_cap.min_fetch if active_cap else 0
    fetch = min(cap, max(per + 1, page * per + 1, min_fetch))
    base_q = parsed.clean_query if parsed.has_operators else query
    upstream_query = active_cap.effective_query(base_q)[:MAX_QUERY] if active_cap else base_q
    eff_time = (parsed.derived_time_range() if (parsed.after and time_range == "any")
                else time_range) or time_range
    sig_parts = [s for s in (
        active_cap.cache_signature() if active_cap else "",
        parsed.cache_signature(),
    ) if s]
    scope_sig = ":".join(sig_parts)
    key = cache.make_key(upstream_query, [s.name for s in specs], eff_time, ss, fetch,
                         deep_policy, mode=mode, capsule_sig=scope_sig)
    saved_rules = domains.rules_map()
    user_rules = saved_rules if personalized else {}
    affinity_map = feedback.domain_affinity() if (personalized and use_affinity and mode == "web") else None

    if use_cache:
        ttl = cache.NEWS_TTL_SECONDS if mode == "news" else None
        hit = cache.get(key, ttl=ttl)
        cached = _from_cache(hit, mode=mode) if hit else None
        if cached:
            merged, engines, consensus = cached
            reps = await reputation.check_domains([h.url for h in merged])
            ranked = _rank_for_mode(mode, merged, query, ranker, reps,
                                    user_rules=user_rules, capsule=active_cap,
                                    parsed_query=parsed, domain_affinity=affinity_map,
                                    img_size=img_size, duration=duration, order=sort_order)
            blocked = _count_blocked(merged, saved_rules, active_cap, parsed,
                                     img_size=img_size, duration=duration, mode=mode) if personalized else 0
            return {"results": engines, "merged": merged, "ranked": ranked,
                    "consensus": consensus, "page": page, "per_page": per,
                    "reps": reps, "user_rules": user_rules,
                    "blocked_count": blocked, "parsed_query": parsed,
                    "personalized": personalized,
                    "order": sort_order, "verbatim": verbatim_on,
                    "window": [r.hit for r in ranked[(page - 1) * per: page * per]],
                    "elapsed": 0.0, "fetch": fetch, "cached_age": hit["age_s"]}

    # Operator site: narrows upstream scope; exclusions union with any active capsule.
    cap_inc = active_cap.effective_provider_include() if active_cap else ()
    op_inc = parsed.provider_include()
    inc_domains = op_inc if op_inc else cap_inc
    exc_list: list[str] = []
    for d in (*(active_cap.effective_provider_exclude() if active_cap else ()),
              *parsed.provider_exclude()):
        if d not in exc_list:
            exc_list.append(d)
    opts = QueryOpts(
        time_range=eff_time,
        safesearch=ss,
        include_domains=inc_domains,
        exclude_domains=tuple(exc_list),
        exclude_terms=parsed.exclude_terms,
        after_date=parsed.after,
        before_date=parsed.before,
        indie_web=bool(active_cap and active_cap.kind == "indie"),
    )
    t0 = time.perf_counter()
    # Deep-tier engines are agentic retrievers that fetch and extract page content
    # server-side: ~6s cold, against ~0.2s for the fast tier, and Valyu's whole
    # payload lands only when it finishes. So run the fast tier first and only pay
    # for the deep tier when it can add something -- fewer filtered results than one page.
    fast_specs = [s for s in specs if s.tier != "deep"]
    deep_specs = [s for s in specs if s.tier == "deep"]
    fast_results = (await _run_specs(fast_specs, upstream_query, fetch, opts, None,
                                     mode=mode, bypass_breaker=bypass_breaker)
                    if fast_specs else [])
    results = list(fast_results)
    if deep_specs:
        # Ignore intentional cooldowns / unkeyed engines when deciding if fast tier failed,
        # and count surviving hits *after* capsule/operator/domain filtering so thin
        # scoped pages actually get deep-tier recall.
        failed = any(
            not r.ok and not r.skipped and r.error != "no key"
            and not (r.error or "").startswith("cooldown (")
            for r in fast_results
        )
        if fast_specs:
            fast_merged = merge(list(fast_results), collapse_syndicated=False)
            fast_surviving = _rank_for_mode(
                mode, fast_merged, query, ranker, None,
                user_rules=user_rules, capsule=active_cap,
                parsed_query=parsed, img_size=img_size, duration=duration,
            )
            thin = failed or len(fast_surviving) < per
        else:
            thin = True
        if deep_policy == "always" or thin:
            results += await _run_specs(deep_specs, upstream_query, fetch, opts, None,
                                        mode=mode, bypass_breaker=bypass_breaker)
        else:
            results += [EngineResult(name=s.name, ok=True, skipped=True, ms=0)
                        for s in deep_specs]
    # syndicated-copy collapsing stays off: it can pair one site's title with
    # another site's URL, which reads as broken to a human. Exact-URL dedupe (below)
    # is always on; duplicates are surfaced rather than hidden when collapse is used.
    merged = merge(list(results), collapse_syndicated=False)
    consensus = engine_consensus(results)
    elapsed = time.perf_counter() - t0

    # Cache runs when healthy engines succeeded and any non-ok entries are
    # already paused in the circuit breaker; cache invalidates automatically
    # once a paused engine recovers or reloads.
    if (results
            and any(r.ok and not r.skipped for r in results)
            and all(r.ok or r.skipped or (r.error or "").startswith("cooldown (")
                    or (r.cooldown_s is not None and r.cooldown_s > 0) for r in results)):
        # Store the *unranked* candidate set: ranking runs on every request, so a
        # weight change applies to already-cached queries instead of waiting out the TTL.
        cache.put(key, cache.normalize_query(query), {
            "v": CACHE_VERSION,
            "merged": [asdict(h) for h in merged],
            "consensus": consensus,
            "engines": [{"name": r.name, "ok": r.ok, "ms": r.ms,
                         "hit_count": len(r.hits),
                         "error": r.error, "cost_usd": r.cost_usd,
                         "skipped": r.skipped,
                         "cooldown_s": r.cooldown_s} for r in results],
        })

    stats.record(results, kind=mode)
    reps = await reputation.check_domains([h.url for h in merged])
    ranked = _rank_for_mode(mode, merged, query, ranker, reps,
                            user_rules=user_rules, capsule=active_cap,
                            parsed_query=parsed, domain_affinity=affinity_map,
                            img_size=img_size, duration=duration, order=sort_order)
    blocked = _count_blocked(merged, saved_rules, active_cap, parsed,
                             img_size=img_size, duration=duration, mode=mode) if personalized else 0
    return {"results": results, "merged": merged, "ranked": ranked,
            "consensus": consensus, "page": page, "per_page": per, "reps": reps,
            "user_rules": user_rules, "blocked_count": blocked, "parsed_query": parsed,
            "personalized": personalized,
            "order": sort_order, "verbatim": verbatim_on,
            "window": [r.hit for r in ranked[(page - 1) * per: page * per]],
            "elapsed": elapsed, "fetch": fetch, "cached_age": None}


def _is_pinned(item: ranking.Ranked, user_rules: dict[str, str] | None) -> bool:
    if item.features and item.features.user_rule == "pin":
        return True
    if not user_rules:
        return False
    matched = domains.match_rule(item.hit.domain, user_rules)
    return bool(matched and matched[1] == "pin")


def _apply_order(ranked: list[ranking.Ranked], order: str,
                 user_rules: dict[str, str] | None = None) -> list[ranking.Ranked]:
    """Post-rank ordering for recency (newest first) or website (alphabetical by host)."""
    if order == "recency":
        now = time.time()
        indexed = []
        for idx, item in enumerate(ranked):
            pin_tier = 0 if _is_pinned(item, user_rules) else 1
            age = parse_age_hours(getattr(item.hit, "published", None), now=now)
            indexed.append(((pin_tier, 0 if age is not None else 1,
                             age if age is not None else 0.0, idx), item))
        indexed.sort(key=lambda pair: pair[0])
        return [item for _, item in indexed]
    if order == "website":
        indexed = []
        for idx, item in enumerate(ranked):
            pin_tier = 0 if _is_pinned(item, user_rules) else 1
            host = hosts.clean_host(getattr(item.hit, "domain", ""), item.hit.url)
            indexed.append(((pin_tier, host, idx), item))
        indexed.sort(key=lambda pair: pair[0])
        return [item for _, item in indexed]
    return ranked


def _order(merged: list, query: str, ranker: str, reps: dict | None = None,
           user_rules: dict[str, str] | None = None,
           capsule: capsules.Capsule | None = None,
           parsed_query: query_parser.ParsedQuery | None = None,
           domain_affinity: dict[str, float] | None = None,
           order: str = "relevance") -> list:
    """Ranker v1 scores features; 'rrf' keeps the raw fusion order for comparison."""
    if ranker == "rrf":
        filtered = ranking.filter_hits(
            merged,
            user_rules=user_rules,
            capsule=capsule,
            parsed_query=parsed_query,
            use_published=True,
        )
        rules = user_rules or {}
        scored = []
        for h in filtered:
            host = ranking.host_of(h.url) or hosts.normalize_host(getattr(h, "domain", ""))
            matched = domains.match_rule(host, rules) if rules else None
            act = matched[1] if matched else ""
            s = h.score + _MEDIA_USER_DELTA.get(act, 0.0) if act else h.score
            scored.append((0 if act == "pin" else 1, s, h))
        scored.sort(key=lambda item: (item[0], -item[1], item[2].best_rank))
        ranked = [ranking.Ranked(hit=h, score=s) for _, s, h in scored]
        return _apply_order(ranked, order, user_rules)
    ranked = ranking.rank(merged, query,
                          diversify_results=(order != "website"),
                          reputation=reps,
                          user_rules=user_rules, capsule=capsule,
                          parsed_query=parsed_query,
                          domain_affinity=domain_affinity)
    return _apply_order(ranked, order, user_rules)


_MEDIA_REP_PENALTY = {"malware": 0.010, "spam": 0.006, "ads": 0.002, "suspicious": 0.002}
_MEDIA_USER_DELTA = {"pin": 0.020, "raise": 0.012, "lower": -0.012}


def _order_media(merged: list, reps: dict | None = None,
                 user_rules: dict[str, str] | None = None,
                 parsed_query: query_parser.ParsedQuery | None = None,
                 use_published: bool = False,
                 hit_filter: Callable[[Any], bool] | None = None,
                 score_delta: Callable[[Any], float] | None = None) -> list:
    """Shared media ranking pipeline: rules, query filter, reputation, pin-first sort."""
    reps = reps or {}
    user_rules = user_rules or {}
    filtered = ranking.filter_hits(
        merged,
        user_rules=user_rules,
        parsed_query=parsed_query,
        use_published=use_published,
        hit_filter=hit_filter,
    )
    scored = []
    for h in filtered:
        host = ranking.host_of(h.url) or hosts.normalize_host(getattr(h, "domain", ""))
        matched = domains.match_rule(host, user_rules) if user_rules else None
        act = matched[1] if matched else ""
        s = h.score
        if act:
            s += _MEDIA_USER_DELTA.get(act, 0.0)
        rep = reps.get(h.domain)
        if rep is not None and getattr(rep, "flagged", False):
            if not (act in ("pin", "raise") and getattr(rep, "source", "") == "list"):
                s -= _MEDIA_REP_PENALTY.get(rep.category, 0.002)
        if score_delta is not None:
            s += score_delta(h)
        scored.append((0 if act == "pin" else 1, s, h))
    scored.sort(key=lambda item: (item[0], -item[1], item[2].best_rank))
    return [ranking.Ranked(hit=h, score=s) for _, s, h in scored]


def _order_images(merged: list, reps: dict | None = None,
                  user_rules: dict[str, str] | None = None,
                  parsed_query: query_parser.ParsedQuery | None = None,
                  img_size: str = "") -> list:
    """Rank image hits by RRF consensus, demoting flagged hosts and tiny icons."""
    hit_filter = (lambda h: _img_size_ok(h, img_size)) if img_size else None

    def _tiny_icon_delta(h) -> float:
        return -0.004 if 0 < max(h.width, h.height) < 120 else 0.0

    return _order_media(
        merged, reps, user_rules=user_rules, parsed_query=parsed_query,
        use_published=False, hit_filter=hit_filter, score_delta=_tiny_icon_delta,
    )


def _order_news(merged: list, reps: dict | None = None,
                user_rules: dict[str, str] | None = None,
                parsed_query: query_parser.ParsedQuery | None = None,
                order: str = "relevance") -> list:
    """Blend RRF consensus with a 36h half-life recency curve for news queries."""
    now = time.time()

    def _recency_delta(h) -> float:
        age = parse_age_hours(h.published, now=now)
        return 0.0015 if age is None else (0.018 / (1.0 + age / 36.0))

    ranked = _order_media(
        merged, reps, user_rules=user_rules, parsed_query=parsed_query,
        use_published=True, score_delta=_recency_delta,
    )
    return _apply_order(ranked, order, user_rules)


def _order_videos(merged: list, reps: dict | None = None,
                  user_rules: dict[str, str] | None = None,
                  parsed_query: query_parser.ParsedQuery | None = None,
                  duration: str = "",
                  order: str = "relevance") -> list:
    """Rank video hits by RRF consensus with domain rules, reputation, and duration filter."""
    hit_filter = (lambda h: _video_duration_ok(h, duration)) if duration else None
    ranked = _order_media(
        merged, reps, user_rules=user_rules, parsed_query=parsed_query,
        use_published=True, hit_filter=hit_filter,
    )
    return _apply_order(ranked, order, user_rules)


def _rank_for_mode(mode: str, merged: list, query: str, ranker: str,
                   reps: dict | None,
                   user_rules: dict[str, str] | None = None,
                   capsule: capsules.Capsule | None = None,
                   parsed_query: query_parser.ParsedQuery | None = None,
                   domain_affinity: dict[str, float] | None = None,
                   img_size: str = "",
                   duration: str = "",
                   order: str = "relevance") -> list:
    if mode == "images":
        return _order_images(merged, reps, user_rules=user_rules,
                             parsed_query=parsed_query, img_size=img_size)
    if mode == "news":
        return _order_news(merged, reps, user_rules=user_rules,
                           parsed_query=parsed_query, order=order)
    if mode == "videos":
        return _order_videos(merged, reps, user_rules=user_rules,
                             parsed_query=parsed_query, duration=duration,
                             order=order)
    return _order(merged, query, ranker, reps, user_rules=user_rules,
                  capsule=capsule, parsed_query=parsed_query,
                  domain_affinity=domain_affinity, order=order)


# ------------------------------------------------------------------- routes
def _safe_next(raw: str) -> str:
    """Only same-site paths, as an allowlist.

    Denying "//" and backslashes was one character away from being wrong; parsing
    the value and rejecting anything with a scheme or netloc is unambiguous.
    """
    if not raw.startswith("/") or raw.startswith("//"):
        return "/"
    # browsers normalise a backslash to "/", so "/\evil.com" is "//evil.com"
    if "\\" in raw:
        return "/"
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw):
        return "/"
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc:
        return "/"
    return raw


def _safe_prefs_next(raw: str) -> str:
    """Validate optional return-to-search URL for /preferences."""
    if not raw:
        return ""
    safe = _safe_next(raw)
    if safe == "/" and raw != "/":
        return ""
    return "" if safe == "/" else safe


MAX_PREFS_HASH_LEN = 2048
_PREFS_HASH_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _encode_prefs_hash(vals: dict[str, str]) -> str:
    payload = {k: str(vals.get(k, "")) for k in sorted(prefs_store.ALLOWED_KEYS)}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_prefs_hash(raw: str) -> dict[str, Any] | None:
    token = (raw or "").strip()
    if not token or len(token) > MAX_PREFS_HASH_LEN or not _PREFS_HASH_RE.match(token):
        return None
    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        data = json.loads(decoded)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _pref_flag(value: Any) -> bool:
    return value is True or value == 1 or value == "1"


def _validate_prefs(
    raw: dict[str, Any],
    request: Request,
    *,
    normalize_engines: bool = True,
) -> dict[str, str]:
    valid_engines = {s.name for s in ENGINES}
    raw_engines = raw.get("engines", [])
    if isinstance(raw_engines, str):
        raw_engines = raw_engines.split(",")
    chosen: list[str] = []
    if isinstance(raw_engines, list):
        for item in raw_engines:
            name = str(item).strip() if normalize_engines else str(item)
            if name in valid_engines and (not normalize_engines or name not in chosen):
                chosen.append(name)
    theme = str(raw.get("theme", ""))
    ss = str(raw.get("ss", "moderate"))
    try:
        per = int(raw.get("per", 10))
    except (TypeError, ValueError):
        per = 10
    # A forged form or sync code cannot enable a provider whose key is absent.
    suggest_avail = _suggest_providers()
    suggest_eng = str(raw.get("suggest_engine", "auto"))
    if suggest_eng not in ("auto", "local") + tuple(suggest_avail):
        suggest_eng = "auto"
    suggest_on = _pref_flag(raw.get("suggest")) and (bool(suggest_avail) or suggest_eng == "local")
    answer_providers = {s.name for s in _answer_specs()}
    answer_eng = str(raw.get("answer_engine", ""))
    if answer_eng not in answer_providers:
        answer_eng = _answer_engine(request)
    answer_on = _pref_flag(raw.get("answer")) and answer_eng in answer_providers
    answer_auto_on = _pref_flag(raw.get("answer_auto")) and answer_on
    return {
        "engines": ",".join(chosen),
        "theme": theme if theme in ("light", "dark") else "",
        "ss": ss if ss in ("off", "moderate", "strict") else "moderate",
        "per": str(per if per in PER_CHOICES else 10),
        "newtab": "1" if _pref_flag(raw.get("newtab")) else "0",
        "suggest": "1" if suggest_on else "0",
        "suggest_engine": suggest_eng,
        "answer": "1" if answer_on else "0",
        "answer_engine": answer_eng,
        "answer_auto": "1" if answer_auto_on else "0",
        "deep": "always" if str(raw.get("deep", "")) == "always" else "auto",
        "affinity": "1" if _pref_flag(raw.get("affinity")) else "0",
    }


def _validate_restored_prefs(decoded: dict[str, Any], request: Request) -> dict[str, str]:
    return _validate_prefs(decoded, request, normalize_engines=True)


_RESTORE_DIFF_FIELDS: tuple[tuple[str, str], ...] = (
    ("engines", "Engines"),
    ("deep", "Run deep engines"),
    ("theme", "Theme"),
    ("ss", "Safesearch"),
    ("per", "Results"),
    ("newtab", "Open results in a new tab"),
    ("suggest", "Live search suggestions"),
    ("suggest_engine", "Suggestions engine"),
    ("answer", "Quick answer"),
    ("answer_auto", "Auto quick answer"),
    ("answer_engine", "Answer engine"),
    ("affinity", "Personal click affinity"),
)


def _effective_engines(raw_engines: str) -> list[str]:
    valid = {s.name for s in ENGINES}
    chosen = [e for e in raw_engines.split(",") if e in valid] if raw_engines else []
    if not chosen:
        chosen = [e for e in DEFAULT_ENGINES if e in valid] or [s.name for s in ENGINES]
    return chosen


def _format_pref_value(key: str, val: str) -> str:
    if key == "engines":
        selected = set(_effective_engines(val))
        labels = [s.label for s in ENGINES if s.name in selected]
        return ", ".join(labels) if labels else "None"
    if key == "deep":
        return "Always" if val == "always" else "Only when needed"
    if key == "theme":
        return {"light": "Light", "dark": "Dark"}.get(val, "System")
    if key == "ss":
        return {"off": "Off", "moderate": "Moderate", "strict": "Strict"}.get(val, "Moderate")
    if key == "per":
        return f"{val} per page"
    if key in ("newtab", "suggest", "answer", "answer_auto", "affinity"):
        return "On" if val == "1" else "Off"
    if key == "suggest_engine":
        return {
            "auto": "Auto",
            "ddg": "DuckDuckGo",
            "serper": "Google (Serper)",
            "brave": "Brave",
            "local": "Local history only",
        }.get(val, val)
    if key == "answer_engine":
        if not val:
            return "None"
        spec = BY_NAME.get(val)
        return spec.label if spec else val
    return val


def _build_restore_diff(
    current: dict[str, str],
    incoming: dict[str, str],
) -> list[tuple[str, str, str]]:
    diffs: list[tuple[str, str, str]] = []
    for key, label in _RESTORE_DIFF_FIELDS:
        cur_val = current.get(key, "")
        inc_val = incoming.get(key, "")
        if key == "engines":
            if set(_effective_engines(cur_val)) == set(_effective_engines(inc_val)):
                continue
        elif cur_val == inc_val:
            continue
        cur_fmt = _format_pref_value(key, cur_val)
        inc_fmt = _format_pref_value(key, inc_val)
        if cur_fmt != inc_fmt:
            diffs.append((label, cur_fmt, inc_fmt))
    return diffs


def _apply_prefs(resp: Response, request: Request, vals: dict[str, str]) -> None:
    saved_ts = prefs_store.save(vals, user=AUTH_USER or "default")
    request.state._prefs_applied = True
    _set_prefs_cookies(resp, request, vals, saved_ts)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: Annotated[str, Query()] = "/") -> Response:
    if not _auth_enabled():
        return RedirectResponse("/", status_code=303)
    sess_user = auth.verify_token(_session(request))
    if sess_user is not None and hmac.compare_digest(sess_user, AUTH_USER):
        return RedirectResponse(_safe_next(next), status_code=303)
    return HTMLResponse(render.login(
        _safe_next(next),
        theme=_cookie(request, "theme"),
        session_days=auth.session_days(),
    ))


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request) -> Response:
    if not _auth_enabled():
        return RedirectResponse("/", status_code=303)
    form = await request.form()
    nxt = _safe_next(str(form.get("next", "/")))
    password = str(form.get("password", ""))
    user = str(form.get("user", AUTH_USER)) or AUTH_USER
    ip = _client_ip(request)
    theme = _cookie(request, "theme")
    days = auth.session_days()

    if auth.blocked(ip):
        return HTMLResponse(render.login(nxt, "Too many attempts. Wait 15 minutes.",
                                         theme=theme, session_days=days),
                            status_code=429)
    if not (hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(password, AUTH_PASS)):
        auth.record_failure(ip)
        return HTMLResponse(render.login(nxt, "Wrong password.",
                                         theme=theme, session_days=days), status_code=401)

    auth.clear_failures(ip)
    token = auth.issue_token(AUTH_USER)
    if not token:
        return HTMLResponse(
            render.login(nxt, "Cannot sign a session: no session secret is configured.",
                         theme=theme, session_days=days),
            status_code=500)
    resp = RedirectResponse(nxt, status_code=303)
    resp.set_cookie(auth.COOKIE_NAME, token, max_age=days * 86400,
                    httponly=True, samesite="lax", secure=_is_https(request),
                    path="/")
    return resp


@app.get("/logout")
async def logout() -> Response:
    target = "/login" if _auth_enabled() else "/"
    resp = RedirectResponse(target, status_code=303)
    resp.delete_cookie(auth.COOKIE_NAME, path="/")
    resp.delete_cookie("ms_session", path="/")
    return resp


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    chosen = set(_pick_engines(request, None))
    return HTMLResponse(render.home([s for s in ENGINES if s.name in chosen],
                                    ENGINES, _cookie(request, "theme"),
                                    suggest=_suggest_enabled(request),
                                    has_keys=_has_keyed_engine()))


@dataclass(frozen=True)
class _PreparedSearch:
    q: str
    quick_bang: bool
    mode: str
    img_size: str
    duration: str
    personalized: bool
    order: str
    verbatim: bool
    capsule: capsules.Capsule | None
    pool: list
    chosen: list[str]
    ss: str
    per: int
    time_range: str
    instant: instant.InstantAnswer | None
    instant_only: bool


def _prepare_search(
    request: Request,
    q: str,
    *,
    page: int,
    time: str | None,
    ss: str | None,
    engines: str | None,
    tab: str,
    capsule: str,
    size: str,
    duration: str = "",
    web: int,
    personalized: int,
    order: str = "relevance",
    verbatim: int = 0,
    per: int | None = None,
    limit: int | None = None,
    use_cookie_per: bool = True,
) -> _PreparedSearch:
    q, quick_bang = _strip_quick_bang(q.strip())
    mode = tab if tab in ("images", "news", "videos") else "web"
    img_size = size if (mode == "images" and size in IMAGE_SIZE_CHOICES) else ""
    vid_duration = duration if (mode == "videos" and duration in VIDEO_DURATION_CHOICES) else ""
    personalized_on = personalized != 0
    sort_order = order if (mode != "images" and order in ORDER_CHOICES) else "relevance"
    verbatim_on = (verbatim != 0) and mode != "images"
    active_capsule = capsules.get(capsule) if mode == "web" and capsule else None
    pool = _pool_for(mode)
    chosen = _pick_engines(request, engines, pool=pool)
    eff_time = time if time is not None else (
        active_capsule.time_range if active_capsule and active_capsule.time_range else None)
    if use_cookie_per:
        ss_cur, per_cur, time_range = _prefs(request, ss, per, eff_time)
        if mode == "images":
            per_cur = per if per in IMAGE_PER_CHOICES else IMAGE_PER_DEFAULT
        elif mode == "videos":
            per_cur = per if per in VIDEO_PER_CHOICES else VIDEO_PER_DEFAULT
    else:
        ss_cur, _, time_range = _prefs(request, ss, None, eff_time)
        per_cur = limit or (IMAGE_PER_DEFAULT if mode == "images"
                            else (VIDEO_PER_DEFAULT if mode == "videos" else 10))
    instant_ans = (instant.evaluate(q)
                   if q and mode == "web" and page == 1 and not active_capsule else None)
    instant_only = bool(instant_ans and instant_ans.skip_engines and not web)
    return _PreparedSearch(
        q=q,
        quick_bang=quick_bang,
        mode=mode,
        img_size=img_size,
        duration=vid_duration,
        personalized=personalized_on,
        order=sort_order,
        verbatim=verbatim_on,
        capsule=active_capsule,
        pool=pool,
        chosen=chosen,
        ss=ss_cur,
        per=per_cur,
        time_range=time_range,
        instant=instant_ans,
        instant_only=instant_only,
    )


async def _execute_search(
    request: Request,
    prep: _PreparedSearch,
    *,
    page: int,
    nocache: int,
    rank: str,
    ans_engine: str = "",
    sync_answer: bool = False,
    auto_answer: bool = False,
) -> tuple[dict[str, Any], answers.AnswerResult | None, bool]:
    search_coro = search(
        prep.q, prep.chosen, page, prep.per, prep.ss, prep.time_range,
        use_cache=not nocache, ranker=rank,
        deep_policy=_cookie(request, "deep", "auto"), mode=prep.mode,
        capsule=prep.capsule,
        use_affinity=_affinity_enabled(request),
        img_size=prep.img_size,
        duration=prep.duration,
        bypass_breaker=bool(nocache),
        personalized=prep.personalized,
        order=prep.order,
        verbatim=prep.verbatim,
    )
    quick_answer: answers.AnswerResult | None = None
    answer_pending = False
    if sync_answer and ans_engine:
        # Explicit ?answer=1 / ?qa=1 (on-demand zero-JS link or bookmark) or API opt-in:
        # web search hits SQLite cache in ~2ms while the answer provider generates synchronously.
        data, quick_answer = await asyncio.gather(
            search_coro,
            answers.get(CLIENT, ans_engine, prep.q, ENV, use_cache=not nocache))
        if quick_answer and quick_answer.cached_age is None:
            stats.record_call(quick_answer.engine, quick_answer.ms, quick_answer.ok,
                              quick_answer.error, kind="answer", cost_usd=quick_answer.cost_usd)
    elif auto_answer and ans_engine:
        # Auto ?-triggered or !quick answer: never block the web results page on a
        # slow answer provider. Serve immediately if cached; otherwise render a
        # non-blocking placeholder that loads via /api/answer (or ?answer=1 with JS off).
        cached_ans = None if nocache else answers.peek_cached(ans_engine, prep.q)
        data = await search_coro
        if cached_ans is not None:
            quick_answer = cached_ans
        else:
            answer_pending = True
    else:
        data = await search_coro
    return data, quick_answer, answer_pending


SEARCH_FORMATS = ("html", "rss", "csv", "json")


def _rss_channel_link(
    request: Request, q: str, engines_on: set[str], time_range: str, ss: str, per: int,
    mode: str, *, capsule: str = "", img_size: str = "", duration: str = "",
    web_override: bool = False, personalized: bool = True,
    order: str = "relevance", verbatim: bool = False,
) -> str:
    path = render._search_url(
        q, engines_on, time_range, ss, per, mode, page=None,
        capsule=capsule, img_size=img_size, duration=duration,
        web_override=web_override, personalized=personalized,
        order=order, verbatim=verbatim,
    ) if q else "/search"
    base, _ = _base_url(request)
    return f"{base}{path}" if base else path


def _export_response(
    fmt: str,
    request: Request,
    *,
    q: str,
    data: dict[str, Any],
    mode: str,
    rank: str,
    active_capsule,
    instant_ans,
    engines_on: set[str],
    time_range: str,
    ss: str,
    per: int,
    img_size: str,
    duration: str = "",
    web_override: bool,
    personalized: bool,
    order: str = "relevance",
    verbatim: bool = False,
    bang: dict | None = None,
) -> Response:
    if fmt == "rss":
        cap_slug = getattr(active_capsule, "slug", "") if (active_capsule and mode == "web") else ""
        chan_link = _rss_channel_link(
            request, q, engines_on, time_range, ss, per, mode,
            capsule=cap_slug, img_size=img_size, duration=duration,
            web_override=web_override, personalized=personalized,
            order=order, verbatim=verbatim,
        )
        return Response(
            render.search_rss_xml(q, data["window"], link=chan_link, mode=mode),
            media_type="application/rss+xml; charset=utf-8",
        )
    if fmt == "csv":
        return Response(
            render.search_csv(data["window"]),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="trivet-results.csv"'},
        )
    if bang:
        return JSONResponse({"query": q, "bang": bang, "results": [],
                             "took_ms": 0, "unique": 0, "raw": 0})
    return JSONResponse(_search_json_payload(
        q=q, mode=mode, active_capsule=active_capsule, instant_ans=instant_ans,
        data=data, quick_answer=None, rank=rank, explain=0,
        order=order, verbatim=verbatim,
        page=data.get("page", 1), per_page=per,
    ))


@app.get("/search", response_class=HTMLResponse)
async def search_page(
    request: Request,
    q: Annotated[str, Query(max_length=512, description="query")] = "",
    page: Annotated[int, Query(ge=1, le=20)] = 1,
    time: Annotated[str | None, Query()] = None,
    ss: Annotated[str | None, Query()] = None,
    per: Annotated[int | None, Query()] = None,
    engines: Annotated[str | None, Query()] = None,
    tab: Annotated[str, Query()] = "web",
    capsule: Annotated[str, Query(max_length=64)] = "",
    size: Annotated[str, Query(max_length=16)] = "",
    duration: Annotated[str, Query(max_length=16)] = "",
    web: Annotated[int, Query()] = 0,
    answer: Annotated[int, Query()] = 0,
    qa: Annotated[int, Query()] = 0,
    nocache: Annotated[int, Query()] = 0,
    rank: Annotated[str, Query()] = "v1",
    personalized: Annotated[int, Query()] = 1,
    order: Annotated[str, Query(max_length=16)] = "relevance",
    verbatim: Annotated[int, Query()] = 0,
    format: Annotated[str, Query()] = "html",
) -> Response:
    fmt = (format or "html").strip().lower()
    if fmt not in SEARCH_FORMATS:
        return Response(
            f"unsupported format: {format} (expected html, rss, csv, or json)",
            status_code=400,
            media_type="text/plain",
        )
    prep = _prepare_search(
        request, q, page=page, time=time, ss=ss, engines=engines,
        tab=tab, capsule=capsule, size=size, duration=duration, web=web,
        personalized=personalized, order=order, verbatim=verbatim,
        per=per, use_cookie_per=True,
    )
    theme = _cookie(request, "theme")

    empty_data = {"results": [], "merged": [], "ranked": [], "reps": {},
                  "user_rules": {}, "blocked_count": 0, "window": [],
                  "elapsed": 0.0, "fetch": 0, "cached_age": None,
                  "personalized": prep.personalized,
                  "order": prep.order, "verbatim": prep.verbatim}

    if not prep.q:
        if fmt != "html":
            return _export_response(
                fmt, request, q="", data=empty_data, mode=prep.mode, rank=rank,
                active_capsule=prep.capsule, instant_ans=None,
                engines_on=set(prep.chosen), time_range=prep.time_range, ss=prep.ss,
                per=prep.per, img_size=prep.img_size, duration=prep.duration,
                web_override=bool(web), personalized=prep.personalized,
                order=prep.order, verbatim=prep.verbatim,
            )
        web_chosen = set(_pick_engines(request, None, pool=ENGINES))
        return HTMLResponse(render.home([s for s in ENGINES if s.name in web_chosen],
                                        ENGINES, theme,
                                        suggest=_suggest_enabled(request),
                                        has_keys=_has_keyed_engine()))

    bang = bangs.resolve(prep.q)
    if bang:
        if fmt != "html":
            return _export_response(
                fmt, request, q=prep.q, data=empty_data, mode=prep.mode, rank=rank,
                active_capsule=prep.capsule, instant_ans=None,
                engines_on=set(prep.chosen), time_range=prep.time_range, ss=prep.ss,
                per=prep.per, img_size=prep.img_size, duration=prep.duration,
                web_override=bool(web), personalized=prep.personalized,
                order=prep.order, verbatim=prep.verbatim, bang=bang,
            )
        return RedirectResponse(bang["url"], status_code=302)

    if not prep.instant_only and not _rate_ok(_session(request) or _client_ip(request)):
        if fmt == "json":
            return JSONResponse({"ok": False, "error": "rate limited"},
                                status_code=429, headers={"Retry-After": "60"})
        if fmt != "html":
            return Response("rate limited", status_code=429,
                            media_type="text/plain", headers={"Retry-After": "60"})
        return HTMLResponse(render.rate_limited(theme), status_code=429,
                            headers={"Retry-After": "60"})

    quick_answer = None
    answer_pending = False
    can_answer = (fmt == "html" and prep.mode == "web" and page == 1 and not prep.instant_only
                  and _answer_enabled(request))
    auto_answer = can_answer and (prep.quick_bang or _answer_wanted(request, prep.q, prep.mode, page))
    explicit_answer = (answer == 1 or qa == 1) and can_answer
    ans_engine = _answer_engine(request) if can_answer else ""

    if prep.instant_only:
        data = empty_data
    else:
        data, quick_answer, answer_pending = await _execute_search(
            request, prep, page=page, nocache=nocache, rank=rank,
            ans_engine=ans_engine, sync_answer=explicit_answer,
            auto_answer=auto_answer,
        )

    if fmt != "html":
        return _export_response(
            fmt, request, q=prep.q, data=data, mode=prep.mode,
            rank=("instant" if prep.instant_only else rank),
            active_capsule=prep.capsule, instant_ans=prep.instant,
            engines_on=set(prep.chosen), time_range=prep.time_range, ss=prep.ss,
            per=prep.per, img_size=prep.img_size, duration=prep.duration,
            web_override=bool(web), personalized=prep.personalized,
            order=prep.order, verbatim=prep.verbatim,
        )

    impression_id = feedback.new_impression_id() if (prep.mode == "web" and not prep.instant_only) else ""
    if prep.mode == "web" and not prep.instant_only and data["window"]:
        # log what is actually shown: a click without an impression cannot be
        # evaluated later, and position bias lives in the impression
        feedback.log_impression(impression_id, prep.q, rank, prep.chosen,
                                data["ranked"][(page - 1) * prep.per: page * prep.per],
                                start_position=(page - 1) * prep.per + 1)
    visible_capsules = capsules.list_all(include_disabled=False)
    if prep.capsule and all(c.slug != prep.capsule.slug for c in visible_capsules):
        visible_capsules.append(prep.capsule)
    raw_flash = request.cookies.get(_DOMAIN_FLASH_COOKIE, "")
    domain_flash = _decode_domain_flash(raw_flash) if raw_flash else None
    current_path = request.url.path + (("?" + request.url.query) if request.url.query else "")
    rss_token = (
        auth.feed_token()
        if (_auth_enabled() and _is_authenticated_request(request))
        else ""
    )
    resp = HTMLResponse(render.results_page(
        q=prep.q, hits=data["window"], page=page, per=prep.per,
        total_unique=len(data["ranked"]), elapsed=data["elapsed"],
        results=data["results"], engines_on=set(prep.chosen), all_engines=prep.pool,
        time_range=prep.time_range, ss=prep.ss, theme=theme,
        cached_age=data["cached_age"], impression_id=impression_id,
        reps=data.get("reps"), new_tab=_cookie(request, "newtab") == "1",
        mode=prep.mode, suggest=_suggest_enabled(request), quick_answer=quick_answer,
        capsule=prep.capsule, all_capsules=visible_capsules,
        user_rules=data.get("user_rules"), blocked_count=data.get("blocked_count", 0),
        csrf=_form_csrf(request), current_url=current_path,
        smallweb_size=smallweb.size(),
        instant_answer=prep.instant, instant_only=prep.instant_only,
        parsed_query=data.get("parsed_query"),
        answer_pending=answer_pending,
        answer_engine_name=ans_engine,
        answer_available=can_answer,
        nocache=bool(nocache),
        img_size=prep.img_size,
        duration=prep.duration,
        web_override=bool(web),
        personalized=prep.personalized,
        order=prep.order,
        verbatim=prep.verbatim,
        auth_enabled=_auth_enabled(),
        domain_flash=domain_flash,
        feed_token=rss_token))
    if raw_flash:
        resp.delete_cookie(_DOMAIN_FLASH_COOKIE, path="/")
    return resp


@app.get("/img")
async def image_proxy(
    u: Annotated[str, Query(max_length=2048)],
    sig: Annotated[str, Query(max_length=64)],
) -> Response:
    """Same-origin thumbnail proxy. Requires both auth and a valid server HMAC."""
    if not thumb_proxy.verify_sig(u, sig):
        return Response("invalid signature", status_code=403, media_type="text/plain")
    try:
        body, media_type = await thumb_proxy.fetch_thumbnail(u)
    except thumb_proxy.DisallowedTarget:
        return Response("disallowed target", status_code=403, media_type="text/plain")
    except thumb_proxy.ProxyError:
        return Response("upstream image unavailable", status_code=502, media_type="text/plain")
    return Response(
        body,
        media_type=media_type,
        headers={
            "Cache-Control": "private, max-age=3600, immutable",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/preferences", response_class=HTMLResponse)
async def preferences_get(
    request: Request,
    saved: Annotated[int, Query()] = 0,
    restored: Annotated[int, Query()] = 0,
    next: Annotated[str, Query()] = "",
    restore: Annotated[str, Query()] = "",
    error: Annotated[str | None, Query()] = None,
) -> Response:
    q = request.query_params.get("q", "")
    next_path = _safe_prefs_next(next)
    if not next_path and q:
        next_path = f"/search?{urlencode({'q': q})}"
    ss_cur, per_cur, _ = _prefs(request, None, None, None)
    chosen_list = _pick_engines(request, None)
    theme_cur = _cookie(request, "theme")
    newtab_cur = _cookie(request, "newtab") == "1"
    deep_cur = _cookie(request, "deep", "auto")
    suggest_on = _suggest_enabled(request)
    suggest_eng_cur = _cookie(request, "suggest_engine", "auto")
    answer_on = _answer_enabled(request)
    answer_eng_cur = _answer_engine(request)
    answer_auto_on = _answer_auto(request)
    affinity_on = _affinity_enabled(request)
    base, _ = _base_url(request)
    setup_base = base or ""
    search_url = f"{setup_base}/search?q=%s"
    suggest_url = _suggest_url_template(setup_base, "%s")
    current_prefs = {
        "engines": ",".join(chosen_list),
        "theme": theme_cur,
        "ss": ss_cur,
        "per": str(per_cur),
        "newtab": "1" if newtab_cur else "0",
        "suggest": "1" if suggest_on else "0",
        "suggest_engine": suggest_eng_cur,
        "answer": "1" if answer_on else "0",
        "answer_engine": answer_eng_cur,
        "answer_auto": "1" if answer_auto_on else "0",
        "deep": deep_cur,
        "affinity": "1" if affinity_on else "0",
    }
    prefs_hash = _encode_prefs_hash(current_prefs)
    restore_url = f"{setup_base}/preferences?restore={prefs_hash}"
    restore_prefill = ""
    restore_error = ""
    restore_diff: list[tuple[str, str, str]] | None = None
    if restore:
        decoded_restore = _decode_prefs_hash(restore)
        if decoded_restore is not None:
            restore_prefill = restore.strip()
            current_norm = _validate_restored_prefs(current_prefs, request)
            incoming_norm = _validate_restored_prefs(decoded_restore, request)
            restore_diff = _build_restore_diff(current_norm, incoming_norm)
        else:
            restore_error = "That preferences link or code is invalid or corrupted."
    return HTMLResponse(render.preferences(
        ENGINES, set(chosen_list), theme_cur, ss_cur, per_cur, q,
        newtab_cur, deep_cur,
        serper_available=_serper_available(),
        brave_available=_brave_available(),
        suggest=suggest_on,
        suggest_engine=suggest_eng_cur,
        answer_engines=_answer_specs(),
        answer=answer_on,
        answer_engine=answer_eng_cur,
        answer_auto=answer_auto_on,
        firefox_urls=(search_url, suggest_url),
        affinity=affinity_on,
        csrf=_form_csrf(request),
        error=error or "",
        saved=(saved == 1),
        restored=(restored == 1),
        next_path=next_path,
        prefs_hash=prefs_hash,
        restore_url=restore_url,
        restore_prefill=restore_prefill,
        restore_error=restore_error,
        restore_diff=restore_diff,
        auth_enabled=_auth_enabled(),
    ))


@app.post("/preferences")
async def preferences_post(request: Request) -> Response:
    form = await request.form()
    if err := _csrf_failure(request, str(form.get("csrf", "")), "/preferences"):
        return err
    if str(form.get("action", "")) == "restore":
        decoded = _decode_prefs_hash(str(form.get("restore", "")))
        if decoded is None:
            return _redirect_status("/preferences", "error", "Invalid preferences code. Nothing was changed.")
        resp = RedirectResponse("/preferences?restored=1", status_code=303)
        _apply_prefs(resp, request, _validate_restored_prefs(decoded, request))
        return resp
    q = str(form.get("q", ""))
    next_path = _safe_prefs_next(str(form.get("next", "")))
    if not next_path and q:
        next_path = f"/search?{urlencode({'q': q})}"
    raw_engines = [str(x) for x in form.getlist("engines")]
    if len(raw_engines) == 1 and "," in raw_engines[0]:
        raw_engines = raw_engines[0].split(",")
    redirect_params = {"saved": "1"}
    if next_path:
        redirect_params["next"] = next_path
    resp = RedirectResponse(f"/preferences?{urlencode(redirect_params)}", status_code=303)
    raw_form: dict[str, Any] = {
        "engines": raw_engines,
        "theme": form.get("theme", ""),
        "ss": form.get("ss", "moderate"),
        "per": form.get("per", "10"),
        "newtab": bool(form.get("newtab")),
        "suggest": form.get("suggest", ""),
        "suggest_engine": form.get("suggest_engine", "auto"),
        "answer": form.get("answer", ""),
        "answer_engine": form.get("answer_engine", ""),
        "answer_auto": form.get("answer_auto", ""),
        "deep": form.get("deep", ""),
        "affinity": form.get("affinity", ""),
    }
    saved_vals = _validate_prefs(raw_form, request, normalize_engines=False)
    _apply_prefs(resp, request, saved_vals)
    return resp


def _key_status() -> dict[str, dict[str, Any]]:
    """Combine SQLite metadata with effective active key sources (last 4 chars only)."""
    return providers.key_metadata()


def _format_key_test_error(label: str, error: str | None) -> str:
    err = (error or "").strip()
    if err in ("HTTP 401", "HTTP 403"):
        return f"{label} test failed: {err} — check API key."
    if err == "HTTP 429":
        return f"{label} test failed: HTTP 429 — rate limited, try again shortly."
    if err == "timeout":
        return f"{label} test failed: timed out — provider did not respond in time."
    if err == "no key":
        return f"{label} test failed: no API key configured."
    return f"{label} test failed: {err or 'unknown error'}."


@app.get("/settings/keys", response_class=HTMLResponse)
async def keys_get(
    request: Request,
    saved: Annotated[str | None, Query()] = None,
    tested: Annotated[str | None, Query()] = None,
    removed: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    message = ""
    message_kind = "saved"
    if tested:
        message = tested
    elif saved:
        message = f"Saved {saved}. The engine is available now."
    elif removed:
        _, active_sources = load_env_with_sources()
        active_src = active_sources.get(removed, "")
        if active_src == "env":
            message = (
                f"Removed {removed} from saved keys. "
                "The environment variable key remains active."
            )
        elif active_src:
            message = (
                f"Removed {removed} from saved keys. "
                f"A key from {active_src} remains active."
            )
        else:
            message = f"Removed {removed} from saved keys."
        message_kind = "removed"
    elif error:
        message = error
        message_kind = "error"
    set_local_cookie = ""
    if _local_csrf_enabled():
        existing = request.cookies.get(_LOCAL_CSRF_COOKIE, "")
        if _verify_local_csrf(existing):
            csrf_token = _csrf_token_for(existing)
        else:
            set_local_cookie = _issue_local_csrf()
            csrf_token = _csrf_token_for(set_local_cookie)
    else:
        csrf_token = _form_csrf(request)
    # every declared engine, not just the ones already keyed: this page is where
    # an unkeyed engine becomes available
    resp = HTMLResponse(render.keys_page(
        SPECS, _key_status(), secrets_store.available(),
        csrf_token, message, _cookie(request, "theme"),
        suggest=_suggest_enabled(request),
        health=stats.latest_health(24),
        breakers={s.name: providers.breaker_status(s.name) for s in SPECS},
        is_error=(message_kind == "error"),
        message_kind=message_kind,
        auth_enabled=_auth_enabled()))
    if set_local_cookie:
        resp.set_cookie(
            _LOCAL_CSRF_COOKIE, set_local_cookie,
            httponly=True, samesite="lax", secure=_is_https(request),
            path="/settings/keys",
        )
    return resp


@app.post("/settings/keys")
async def keys_post(request: Request) -> Response:
    if not _auth_enabled() and not _loopback(BIND_HOST):
        # no session exists to bind a CSRF token to, and anyone can reach this page
        return _redirect_status("/settings/keys", "error", "Key changes require authentication.")
    if not _same_origin(request):
        return _redirect_status("/settings/keys", "error", "Cross-site request blocked.")
    form = await _str_form(request)
    submitted_csrf = form.get("csrf", "")
    expected_csrf = _csrf(request)
    if not expected_csrf and _auth_enabled() and _basic_ok(request.headers.get("authorization", "")):
        expected_csrf = _form_csrf(request)
    if not expected_csrf or not submitted_csrf or not hmac.compare_digest(submitted_csrf, expected_csrf):
        return _redirect_status("/settings/keys", "error", "Bad or expired form token.")
    key = form.get("key", "")
    valid = {name for spec in SPECS for name in spec.env}
    if key not in valid:
        return _redirect_status("/settings/keys", "error", "Unknown key name.")
    matching_specs = [s for s in SPECS if key in s.env]
    action = form.get("action", "save")
    try:
        if action == "test":
            spec = matching_specs[0] if matching_specs else None
            if not spec:
                return _redirect_status("/settings/keys", "error", "Unknown engine.")
            res = await run_engine(CLIENT, spec, "trivet", 1, ENV, 8.0, QueryOpts(),
                                   mode="web", bypass_breaker=True)
            if res.ok:
                msg = f"{spec.label}: OK ({res.ms}ms, {len(res.hits)} result{'s' if len(res.hits) != 1 else ''})"
                return _redirect_status("/settings/keys", "tested", msg)
            return _redirect_status("/settings/keys", "error", _format_key_test_error(spec.label, res.error))
        if action == "delete":
            secrets_store.delete(key)
            for s in matching_specs:
                providers.breaker_reset(s.name)
            _reload_engines()
            return _redirect_status("/settings/keys", "removed", key)
        value = form.get("value", "").strip()
        if not value:
            return RedirectResponse("/settings/keys", status_code=303)
        secrets_store.save(key, value)
    except secrets_store.NoSecret as exc:
        return _redirect_status("/settings/keys", "error", str(exc))
    except ValueError as exc:
        return _redirect_status("/settings/keys", "error", str(exc))
    except Exception as exc:  # noqa: BLE001 - SQLite errors should not 500
        return _redirect_status("/settings/keys", "error", f"Could not update key: {type(exc).__name__}")
    for s in matching_specs:
        providers.breaker_reset(s.name)
    _reload_engines()
    return _redirect_status("/settings/keys", "saved", key)


@app.get("/stats", response_class=HTMLResponse)
async def stats_page(request: Request, hours: Annotated[int, Query()] = 24) -> HTMLResponse:
    hours = 168 if hours > 24 else 24
    return HTMLResponse(render.stats_page(
        stats.summary(hours), hours, {s.name: s.label for s in SPECS},
        suggest=_suggest_enabled(request),
        monthly=stats.monthly_summary(),
        breakers={s.name: providers.breaker_status(s.name) for s in ENGINES},
        theme=_cookie(request, "theme"),
        auth_enabled=_auth_enabled()))


@app.get("/stats/feedback", response_class=HTMLResponse)
async def stats_feedback_page(
    request: Request,
    saved: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    domain_rows = feedback.domain_report()
    return HTMLResponse(render.feedback_page(
        totals=feedback.totals(),
        positions=feedback.position_report(),
        domain_rows=domain_rows,
        zero_clicks=feedback.zero_click_queries(20),
        affinity=feedback.domain_affinity_from_rows(domain_rows),
        eval_saved=feedback.list_eval_queries(),
        affinity_on=_affinity_enabled(request),
        csrf=_form_csrf(request),
        message=saved or "",
        error=error or "",
        theme=_cookie(request, "theme"),
        suggest=_suggest_enabled(request),
        auth_enabled=_auth_enabled(),
    ))


@app.get("/about", response_class=HTMLResponse)
async def about(request: Request) -> HTMLResponse:
    return HTMLResponse(render.about(ENGINES, _cookie(request, "theme"),
                                     suggest=_suggest_enabled(request),
                                     auth_enabled=_auth_enabled()))


def _base_url(request: Request) -> tuple[str | None, str]:
    """Resolve and validate the public origin for OpenSearch / Firefox URLs."""
    base = os.environ.get("TRIVET_BASE_URL", "").rstrip("/")
    if base:
        return base, ""
    parts = urlsplit(str(request.base_url))
    host = (parts.hostname or "").lower()
    allowed = {h.strip().lower() for h in
               os.environ.get("TRIVET_HOSTS", "").split(",") if h.strip()}
    if allowed and host not in allowed:
        return None, "unknown host"
    if parts.scheme not in ("http", "https"):
        return None, "bad scheme"
    if not host or not all(c.isalnum() or c in ".-:" for c in parts.netloc):
        return None, "bad host"
    scheme = parts.scheme
    peer = request.client.host if request.client else ""
    if peer in _TRUSTED_PROXIES:
        fwd = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if fwd in ("http", "https"):
            scheme = fwd
    return f"{scheme}://{parts.netloc}", ""


def _suggest_url_template(base: str, placeholder: str, *, include_token: bool = True) -> str:
    if not _suggest_providers():
        return ""
    url = f"{base}/api/suggest?q={placeholder}&format=opensearch"
    if include_token and _auth_enabled():
        tok = auth.suggest_token()
        if tok:
            url += f"&token={tok}"
    return url


@app.get("/opensearch.xml")
async def opensearch(request: Request) -> Response:
    """The host comes from the request, so it must be validated and escaped: a
    forged Host header used to be reflected straight into the XML."""
    base, err = _base_url(request)
    if not base:
        return Response(err, status_code=400, media_type="text/plain")
    suggest_url = _suggest_url_template(
        base, "{searchTerms}", include_token=_is_authenticated_request(request))
    return Response(render.opensearch_xml(base, suggest_url),
                    media_type="application/opensearchdescription+xml")


@app.get("/favicon.svg")
async def favicon() -> Response:
    return Response(render.FAVICON, media_type="image/svg+xml")


STATIC_CACHE_CONTROL = "public, max-age=31536000, immutable"


def _etag_matches(if_none_match: str, etag: str) -> bool:
    if not if_none_match:
        return False
    for raw in if_none_match.split(","):
        tag = raw.strip()
        if tag == "*":
            return True
        if tag.startswith("W/"):
            tag = tag[2:].strip()
        if tag == etag:
            return True
    return False


@app.get("/static/{name}")
async def static_asset(name: str, request: Request) -> Response:
    asset = render.STATIC_ASSETS.get(name)
    if asset is None:
        return Response("Not Found", status_code=404, media_type="text/plain")
    body, media_type, etag = asset
    headers = {
        "Cache-Control": STATIC_CACHE_CONTROL,
        "ETag": etag,
    }
    if _etag_matches(request.headers.get("if-none-match", ""), etag):
        return Response(status_code=304, headers=headers)
    return Response(body, media_type=media_type, headers=headers)


@app.post("/domains/action")
async def domain_action_post(request: Request) -> Response:
    """Inline one-click domain action from a search result menu."""
    form = await _str_form(request)
    nxt = _safe_next(form.get("next", "/settings/domains"))
    if err := _csrf_failure(request, form.get("csrf", ""), "/settings/domains"):
        return err
    raw_domain = form.get("domain", "")
    matched_domain = form.get("matched_domain", "")
    action = form.get("action", "")
    act_low = action.strip().lower()
    is_clear = act_low in ("", "normal", "clear", "reset", "delete", "remove")
    is_undo = form.get("undo") == "1"

    target_raw = raw_domain
    if is_clear and matched_domain:
        norm_child = domains.normalize_domain(raw_domain, allow_paths=False)
        norm_parent = domains.normalize_domain(matched_domain, allow_paths=False)
        if norm_parent and (
            not norm_child
            or norm_child == norm_parent
            or norm_child.endswith("." + norm_parent)
        ):
            target_raw = norm_parent

    prev = domains.get_rule(target_raw)
    prev_action = prev["action"] if prev else ""
    prev_note = prev["note"] if prev else ""
    note_to_save = form["note"] if "note" in form else prev_note

    try:
        saved_domain = domains.set_rule(target_raw, action, note_to_save)
    except ValueError as exc:
        return _redirect_status("/settings/domains", "error", str(exc))

    resp = RedirectResponse(nxt, status_code=303)
    flash_token = _encode_domain_flash({
        "d": saved_domain,
        "a": "normal" if is_clear else act_low,
        "pa": prev_action,
        "pn": prev_note,
        "u": is_undo,
    })
    resp.set_cookie(
        _DOMAIN_FLASH_COOKIE,
        flash_token,
        max_age=_DOMAIN_FLASH_TTL,
        httponly=True,
        samesite="lax",
        secure=_is_https(request),
        path="/",
    )
    return resp


@app.get("/settings/domains", response_class=HTMLResponse)
async def domains_get(
    request: Request,
    saved: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    return HTMLResponse(render.domains_page(
        rules=domains.list_rules(),
        csrf=_form_csrf(request),
        message=saved or "",
        error=error or "",
        theme=_cookie(request, "theme"),
        suggest=_suggest_enabled(request),
        auth_enabled=_auth_enabled(),
    ))


@app.post("/settings/domains")
async def domains_post(request: Request) -> Response:
    form = await _str_form(request)
    if err := _csrf_failure(request, form.get("csrf", ""), "/settings/domains"):
        return err
    mode = form.get("mode", "save")
    try:
        if mode == "delete":
            d = domains.normalize_domain(form.get("domain", ""))
            domains.delete_rule(d)
            return _redirect_status("/settings/domains", "saved", f"Removed rule for {d}.")
        if mode == "import":
            raw = form.get("bulk", "")
            default_act = form.get("default_action", "block")
            added, skipped = domains.import_text(raw, default_action=default_act)
            if not added:
                msg = "No valid domains found to import."
                return _redirect_status("/settings/domains", "error", msg)
            msg = f"Imported {added} domain rule{'s' if added != 1 else ''}"
            if skipped:
                msg += f" ({skipped} skipped)"
            return _redirect_status("/settings/domains", "saved", msg + ".")
        d = domains.set_rule(form.get("domain", ""), form.get("action", "block"),
                             form.get("note", ""))
        act = form.get("action", "block").strip().lower()
        label = domains.ACTION_LABELS.get(act, act).lower()
        return _redirect_status("/settings/domains", "saved", f"Marked {d} as {label}.")
    except ValueError as exc:
        return _redirect_status("/settings/domains", "error", str(exc))


@app.get("/settings/domains/export")
async def domains_export(fmt: Annotated[str, Query()] = "json") -> Response:
    if fmt == "ublacklist":
        return Response(
            domains.export_ublacklist(),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="trivet-ublacklist.txt"'},
        )
    return Response(
        domains.export_json(),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="trivet-domains.json"'},
    )


@app.get("/settings/capsules", response_class=HTMLResponse)
async def capsules_get(
    request: Request,
    edit: Annotated[str, Query()] = "",
    saved: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    editing = capsules.get(edit) if edit else None
    if editing and editing.builtin:
        editing = None
    base, _ = _base_url(request)
    return HTMLResponse(render.capsules_page(
        all_capsules=capsules.list_all(include_disabled=True),
        editing=editing,
        csrf=_form_csrf(request),
        message=saved or "",
        error=error or "",
        theme=_cookie(request, "theme"),
        suggest=_suggest_enabled(request),
        base_url=base or "",
        smallweb_size=smallweb.size(),
        auth_enabled=_auth_enabled(),
    ))


@app.post("/settings/capsules")
async def capsules_post(request: Request) -> Response:
    form = await _str_form(request)
    if err := _csrf_failure(request, form.get("csrf", ""), "/settings/capsules"):
        return err
    action = form.get("action", "save")
    try:
        if action == "delete":
            slug = form.get("slug", "")
            capsules.delete_custom(slug)
            return _redirect_status("/settings/capsules", "saved", f"Deleted capsule '{slug}'.")
        if action == "toggle":
            slug = form.get("slug", "")
            enabled = form.get("enabled", "1") == "1"
            capsules.set_enabled(slug, enabled)
            state = "enabled" if enabled else "hidden"
            return _redirect_status("/settings/capsules", "saved", f"Capsule '{slug}' {state}.")
        cap = capsules.save_custom(
            name=form.get("name", ""),
            slug=form.get("slug", ""),
            description=form.get("description", ""),
            include_raw=form.get("include_domains", ""),
            exclude_raw=form.get("exclude_domains", ""),
            keywords=form.get("keywords", ""),
            time_range=form.get("time_range", ""),
            enabled=True,
        )
        return _redirect_status("/settings/capsules", "saved", f"Saved capsule '{cap.name}'.")
    except ValueError as exc:
        return _redirect_status("/settings/capsules", "error", str(exc))


@app.get("/settings/bangs", response_class=HTMLResponse)
async def bangs_get(
    request: Request,
    edit: Annotated[str, Query()] = "",
    saved: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    custom = bangs.list_custom()
    editing = next((b for b in custom if b["trigger"] == edit.strip().lstrip("!").lower()), None) if edit else None
    return HTMLResponse(render.bangs_page(
        custom_bangs=custom,
        builtin_count=bangs.size(),
        editing=editing,
        csrf=_form_csrf(request),
        message=saved or "",
        error=error or "",
        theme=_cookie(request, "theme"),
        suggest=_suggest_enabled(request),
        auth_enabled=_auth_enabled(),
    ))


@app.post("/settings/bangs")
async def bangs_post(request: Request) -> Response:
    form = await _str_form(request)
    if err := _csrf_failure(request, form.get("csrf", ""), "/settings/bangs"):
        return err
    action = form.get("action", "save")
    try:
        if action == "delete":
            trig = bangs.normalize_trigger(form.get("trigger", ""))
            bangs.delete_custom(trig)
            return _redirect_status("/settings/bangs", "saved", f"Deleted bang !{trig}.")
        saved = bangs.save_custom(
            form.get("trigger", ""),
            form.get("name", ""),
            form.get("template", ""),
        )
        return _redirect_status("/settings/bangs", "saved", f"Saved !{saved['trigger']} ({saved['name']}).")
    except ValueError as exc:
        return _redirect_status("/settings/bangs", "error", str(exc))


@app.get("/api/answer")
async def api_answer(
    request: Request,
    q: Annotated[str, Query(min_length=1, max_length=512)],
    engine: Annotated[str, Query(max_length=32)] = "",
    nocache: Annotated[int, Query()] = 0,
    format: Annotated[str, Query()] = "html",
) -> JSONResponse:
    """Non-blocking / on-demand quick answer endpoint.

    Returns server-sanitized HTML (default) or structured JSON without re-running
    web search engines.
    """
    q, _ = _strip_quick_bang(q.strip())
    if not q or not any(ch.isalnum() for ch in answers.question(q)):
        return JSONResponse(
            {"ok": False, "error": "Enter a question with words or numbers to get a quick answer."},
            status_code=400, headers={"Cache-Control": "no-store"})
    chosen = _ondemand_answer_engine(request, engine.strip().lower()) if _answer_enabled(request) else ""
    if not chosen:
        return JSONResponse({"ok": False, "error": "no configured answer engine available"},
                            status_code=403, headers={"Cache-Control": "no-store"})
    bucket = "answer:" + (_session(request) or _client_ip(request))
    if not _rate_ok(bucket, limit=20):
        return JSONResponse({"ok": False, "error": "Too many requests. Wait a minute and try again."},
                            status_code=429, headers={"Retry-After": "60", "Cache-Control": "no-store"})
    res = await answers.get(CLIENT, chosen, q, ENV, use_cache=not nocache)
    if res.cached_age is None:
        stats.record_call(res.engine, res.ms, res.ok, res.error, kind="answer",
                          cost_usd=res.cost_usd)
    spec = BY_NAME.get(res.engine)
    label = spec.label if spec else res.engine
    if format == "json":
        visible_sources, _ = render._canonical_citations(res.citations)
        return JSONResponse({
            "ok": res.ok,
            "engine": res.engine,
            "label": label,
            "text": res.text,
            "answer": res.text,
            "citations": [{"title": c.title, "url": href} for c, href in visible_sources],
            "ms": res.ms,
            "cached_age": res.cached_age,
            "cached_age_s": res.cached_age,
            "error": res.error or None,
        }, headers={"Cache-Control": "no-store"})
    html = render._quick_answer(res, new_tab=_cookie(request, "newtab") == "1", query=q)
    return JSONResponse({
        "ok": res.ok,
        "engine": res.engine,
        "label": label,
        "ms": res.ms,
        "error": res.error or None,
        "html": html,
    }, headers={"Cache-Control": "no-store"})


@app.get("/api/bangs")
async def api_bangs(
    q: Annotated[str, Query(max_length=64)] = "",
    limit: Annotated[int, Query(ge=1, le=16)] = 8,
) -> JSONResponse:
    """Zero-cost local prefix autocomplete for `!` bangs (custom + Kagi dataset)."""
    items = bangs.search(q, limit=limit)
    return JSONResponse(
        {"query": q, "bangs": items},
        headers={"Cache-Control": "private, max-age=30"},
    )


@app.get("/debug/rank", response_class=HTMLResponse)
async def debug_rank(
    request: Request,
    q: Annotated[str, Query(max_length=512)] = "",
    engines: Annotated[str | None, Query()] = None,
    capsule: Annotated[str, Query(max_length=64)] = "",
    nocache: Annotated[int, Query()] = 0,
    saved: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    if not q.strip():
        return HTMLResponse("<p style='font-family:system-ui;padding:2rem'>"
                            "Add ?q=your+query</p>")
    if not _rate_ok(_session(request) or _client_ip(request)):
        return HTMLResponse(render.rate_limited(_cookie(request, "theme")),
                            status_code=429, headers={"Retry-After": "60"})
    chosen = _pick_engines(request, engines)
    active_capsule = capsules.get(capsule) if capsule else None
    use_aff = _affinity_enabled(request)
    # same depth as the real results view, so the table explains what the user sees
    data = await search(q.strip(), chosen, 1, 10, "moderate", "any",
                        use_cache=not nocache, ranker="v1", capsule=active_capsule,
                        use_affinity=use_aff)
    rrf = await search(q.strip(), chosen, 1, 10, "moderate", "any",
                       use_cache=True, ranker="rrf", capsule=active_capsule)
    cur_url = request.url.path + (("?" + request.url.query) if request.url.query else "")
    return HTMLResponse(render.rank_debug(q.strip(), data["ranked"][:20],
                                          rrf["ranked"][:20],
                                          ranking.load_config(),
                                          data["cached_age"] is not None,
                                          data.get("reps") or {},
                                          capsule=active_capsule,
                                          csrf=_form_csrf(request),
                                          next_url=cur_url,
                                          message=saved or "",
                                          error=error or "",
                                          theme=_cookie(request, "theme"),
                                          suggest=_suggest_enabled(request),
                                          auth_enabled=_auth_enabled()))


@app.post("/debug/eval")
async def debug_eval_post(request: Request) -> Response:
    form = await _str_form(request)
    nxt = _safe_next(form.get("next", "/stats/feedback"))
    if err := _csrf_failure(request, form.get("csrf", ""), nxt):
        return err
    action = form.get("action", "save")
    try:
        if action == "delete":
            feedback.delete_eval_query(form.get("query", ""))
            return _redirect_status(nxt, "saved", "Removed eval bookmark.")
        expected = [line.strip() for line in form.get("expected", "").splitlines() if line.strip()]
        feedback.save_eval_query(form.get("query", ""), expected, form.get("notes", ""))
        return _redirect_status(nxt, "saved", "Saved to eval set.")
    except ValueError as exc:
        return _redirect_status(nxt, "error", str(exc))


@app.get("/debug/eval/export")
async def debug_eval_export() -> Response:
    return Response(
        feedback.export_eval_json(),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="trivet-eval-queries.json"'},
    )


@app.post("/api/click")
async def api_click(request: Request) -> JSONResponse:
    """Beacon target: records which impression position the user opened."""
    bucket = "click:" + (_session(request) or _client_ip(request))
    if not _rate_ok(bucket, limit=120):
        return JSONResponse({"ok": False, "error": "rate limited"},
                            status_code=429, headers={"Retry-After": "60"})
    try:
        body = await request.json()
        iid = str(body.get("impression_id", ""))[:32]
        pos = int(body.get("position", 0))
        url = str(body.get("url", ""))[:2048]
    except (ValueError, TypeError):
        return JSONResponse({"ok": False, "error": "bad payload"}, status_code=400)
    if not iid or pos < 1 or not url.lower().startswith(("http://", "https://")):
        return JSONResponse({"ok": False, "error": "bad payload"}, status_code=400)
    return JSONResponse({"ok": feedback.log_click(iid, pos, url)})


async def _fetch_live_suggestions(provider: str, query: str) -> list[str]:
    if provider == "ddg":
        return await suggest.get_ddg(CLIENT, query)
    if provider == "serper":
        return await suggest.get(CLIENT, query, ENV.get("SERPER_API_KEY", ""))
    if provider == "brave":
        # Respect Brave's 1 req/s rate limit without blocking or triggering 429s.
        if not providers.try_acquire_interval("brave", 1.1):
            return suggest.local_history(query)
        return await suggest.get_brave(CLIENT, query, ENV.get("BRAVE_API_KEY", ""))
    return []


@app.get("/api/suggest")
async def api_suggest(
    request: Request,
    q: Annotated[str, Query(max_length=200)] = "",
    format: Annotated[str, Query()] = "json",
) -> JSONResponse:
    """Same-origin or token-scoped proxy for query completions (Serper, Brave, local fallback).

    Supports both Trivet's UI shape (`format=json`) and Firefox/OpenSearch
    suggestions (`format=opensearch`, returning `[q, suggestions]` with
    `application/x-suggestions+json`).
    """
    if not _suggest_enabled(request):
        return JSONResponse({"ok": False, "error": "autosuggest requires Serper, Brave, or local history enabled"},
                            status_code=403)
    opensearch_fmt = format == "opensearch"
    media = "application/x-suggestions+json" if opensearch_fmt else "application/json"

    def _payload(values: list[str], cache_hdr: str) -> JSONResponse:
        body: Any = [q, values] if opensearch_fmt else {"query": query, "suggestions": values}
        return JSONResponse(body, media_type=media, headers={"Cache-Control": cache_hdr})

    query = suggest.normalize(q)
    low_q = query.lower()
    if (len(query) < 2 or query.startswith("!") or " !" in query
            or low_q.startswith(("http://", "https://", "site:", "-site:"))):
        return _payload([], "private, max-age=60")
    bucket = "suggest:" + (_session(request) or _client_ip(request))
    if not _rate_ok(bucket, limit=60):
        return JSONResponse({"ok": False, "error": "rate limited"},
                            status_code=429, headers={"Retry-After": "60"})

    pref = _cookie(request, "suggest_engine", "auto")
    if pref == "local":
        return _payload(suggest.local_history(query, limit=8), "private, max-age=30")
    local = suggest.local_history(query, limit=4)

    primary = _suggest_engine(request)
    # Never silently fall back across vendors: "auto" stays on free DuckDuckGo
    # (+ local history), and an explicit paid vendor stays on that vendor.
    if pref in ("auto", "ddg", "serper", "brave"):
        order = [primary] if primary else []
    else:
        order = [primary] + [p for p in _suggest_providers() if p != primary]
    values: list[str] = []
    live_ok = False
    for prov in order:
        if not prov:
            continue
        t0 = time.perf_counter()
        try:
            values = await _fetch_live_suggestions(prov, query)
            live_ok = True
            stats.record_call(prov, int((time.perf_counter() - t0) * 1000), True, kind="suggest")
            break
        except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
            stats.record_call(prov, int((time.perf_counter() - t0) * 1000), False,
                              error=type(exc).__name__, kind="suggest")
            continue

    if not live_ok:
        return _payload(local, "no-store")
    merged = suggest.merge_suggestions(values, local, query) if local else values
    return _payload(merged, "private, max-age=60")


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"ok": True, "version": __version__,
            "engines": [s.name for s in ENGINES],
            "image_engines": [s.name for s in ENGINES if s.image_fn is not None],
            "news_engines": [s.name for s in ENGINES if s.news_fn is not None],
            "video_engines": [s.name for s in ENGINES if s.video_fn is not None],
            "answer_engines": [s.name for s in _answer_specs()],
            "suggest_providers": _suggest_providers(),
            "cache": cache.stats(),
            "domain_rules": domains.count(),
            "capsules": capsules.count(),
            "custom_bangs": bangs.custom_count(),
            "datasets": {"smallweb": smallweb.size(), "bangs": bangs.size()}}


def _instant_dict(ans: instant.InstantAnswer | None) -> dict[str, Any] | None:
    if ans is None:
        return None
    return {
        "kind": ans.kind,
        "label": ans.label,
        "headline": ans.headline,
        "subline": ans.subline,
        "rows": [{"label": k, "value": v} for k, v in ans.rows],
        "swatch": ans.swatch or None,
    }


def _search_result_rows(hits: list, mode: str) -> list[dict[str, Any]]:
    rows = []
    for h in hits:
        item: dict[str, Any] = {
            "title": h.title, "url": h.url, "snippet": h.snippet,
            "engines": h.engines, "agreement": h.agreement,
            "score": round(h.score, 5), "published": h.published,
        }
        if mode == "images":
            item.update({
                "domain": h.domain,
                "image_url": h.image_url,
                "thumb_url": h.thumb_url,
                "proxy_thumb_url": thumb_proxy.proxy_path(h.thumb_url or h.image_url),
                "width": h.width,
                "height": h.height,
            })
        elif mode == "news":
            item.update({
                "domain": h.domain,
                "source": h.source_name or h.domain,
            })
        elif mode == "videos":
            item.update({
                "domain": h.domain,
                "thumb_url": h.thumb_url,
                "proxy_thumb_url": thumb_proxy.proxy_path(h.thumb_url) if h.thumb_url else "",
                "duration": h.duration,
                "channel": h.channel,
                "views": h.views,
                "source": h.source_name or h.domain,
            })
        rows.append(item)
    return rows


def _search_json_payload(
    *,
    q: str,
    mode: str,
    active_capsule,
    instant_ans,
    data: dict[str, Any],
    quick_answer,
    rank: str,
    explain: int = 0,
    order: str = "relevance",
    verbatim: bool = False,
    page: int | None = None,
    per_page: int | None = None,
) -> dict[str, Any]:
    rows = _search_result_rows(data["window"], mode)
    eff_page = max(1, int(page if page is not None else data.get("page", 1)))
    eff_per = max(1, int(per_page if per_page is not None else data.get("per_page", len(rows) or 10)))
    unique = len(data["ranked"])
    total_pages = max(1, math.ceil(unique / eff_per))
    has_more = eff_page < total_pages
    consensus = (
        data["consensus"]
        if "consensus" in data
        else engine_consensus(data["results"])
    )
    return {
        "query": q,
        "mode": mode,
        "capsule": ({"slug": active_capsule.slug, "name": active_capsule.name}
                    if active_capsule else None),
        "operators": (
            {"include_domains": list(data["parsed_query"].include_domains),
             "exclude_domains": list(data["parsed_query"].exclude_domains),
             "exact_phrases": list(data["parsed_query"].exact_phrases),
             "exclude_terms": list(data["parsed_query"].exclude_terms),
             "after": data["parsed_query"].after or None,
             "before": data["parsed_query"].before or None}
            if data.get("parsed_query") and data["parsed_query"].has_operators else None
        ),
        "instant": _instant_dict(instant_ans),
        "personalized": data.get("personalized", True),
        "order": data.get("order", order),
        "verbatim": data.get("verbatim", verbatim),
        "blocked_count": data.get("blocked_count", 0),
        "took_ms": int(data["elapsed"] * 1000),
        "cached_age_s": round(data["cached_age"], 1) if data["cached_age"] is not None else None,
        "quick_answer": ({
            "engine": quick_answer.engine, "answer": quick_answer.text,
            "citations": _sanitize_citations(quick_answer.citations),
            "ms": quick_answer.ms, "cached_age_s": quick_answer.cached_age,
            "error": quick_answer.error or None,
        } if quick_answer else None),
        "page": eff_page,
        "per_page": eff_per,
        "total_pages": total_pages,
        "has_more": has_more,
        "unique": unique,
        "raw": sum(_engine_hit_count(r) for r in data["results"] if r.ok),
        "consensus": consensus,
        "engines": [{"name": r.name, "ok": r.ok, "count": _engine_hit_count(r), "ms": r.ms,
                     "error": r.error, "cost_usd": r.cost_usd,
                     "skipped": r.skipped,
                     **({"cooldown_s": round(r.cooldown_s, 1)} if r.cooldown_s else {})}
                    for r in data["results"]],
        "results": rows,
        "ranker": f"rrf-{mode}" if mode in ("images", "news", "videos") else rank,
        "ranked_all": [
            {"rank": i, "title": r.hit.title, "url": r.hit.url,
             "score": round(r.score, 5),
             **({"features": r.features.as_dict()} if explain and r.features else {})}
            for i, r in enumerate(data["ranked"], start=1)],
    }


@app.get("/api/search")
async def api_search(
    request: Request,
    q: Annotated[str, Query(min_length=1, max_length=512)],
    page: Annotated[int, Query(ge=1, le=20)] = 1,
    limit: Annotated[int | None, Query(ge=1, le=50)] = None,
    time: str | None = None,
    ss: str | None = None,
    engines: str | None = None,
    tab: Annotated[str, Query()] = "web",
    capsule: Annotated[str, Query(max_length=64)] = "",
    size: Annotated[str, Query(max_length=16)] = "",
    duration: Annotated[str, Query(max_length=16)] = "",
    web: Annotated[int, Query()] = 0,
    answer: Annotated[int, Query()] = 0,
    include_answer: Annotated[int, Query()] = 0,
    nocache: Annotated[int, Query()] = 0,
    rank: Annotated[str, Query()] = "v1",
    explain: Annotated[int, Query()] = 0,
    personalized: Annotated[int, Query()] = 1,
    order: Annotated[str, Query(max_length=16)] = "relevance",
    verbatim: Annotated[int, Query()] = 0,
) -> JSONResponse:
    prep = _prepare_search(
        request, q, page=page, time=time, ss=ss, engines=engines,
        tab=tab, capsule=capsule, size=size, duration=duration, web=web,
        personalized=personalized, order=order, verbatim=verbatim,
        limit=limit, use_cookie_per=False,
    )
    if not prep.q:
        return JSONResponse({"ok": False, "error": "empty query"}, status_code=400)
    bang = bangs.resolve(prep.q)
    if bang:
        return JSONResponse({"query": prep.q, "bang": bang, "results": [],
                             "took_ms": 0, "unique": 0, "raw": 0})
    if prep.instant_only:
        return JSONResponse({
            "query": prep.q, "mode": prep.mode, "capsule": None,
            "instant": _instant_dict(prep.instant),
            "personalized": prep.personalized,
            "order": prep.order, "verbatim": prep.verbatim,
            "blocked_count": 0, "took_ms": 0, "cached_age_s": None,
            "quick_answer": None,
            "page": page, "per_page": prep.per, "total_pages": 1, "has_more": False,
            "unique": 0, "raw": 0, "consensus": {},
            "engines": [], "results": [], "ranker": "instant", "ranked_all": [],
        })
    if not _rate_ok(_session(request) or _client_ip(request)):
        return JSONResponse({"ok": False, "error": "rate limited"},
                            status_code=429, headers={"Retry-After": "60"})
    want_answer = (prep.mode == "web" and page == 1
                   and _answer_enabled(request)
                   and (include_answer == 1 or answer == 1 or prep.quick_bang))
    ans_eng = _answer_engine(request) if want_answer else ""
    data, quick_answer, _ = await _execute_search(
        request, prep, page=page, nocache=nocache, rank=rank,
        ans_engine=ans_eng, sync_answer=want_answer,
    )
    return JSONResponse(_search_json_payload(
        q=prep.q, mode=prep.mode, active_capsule=prep.capsule, instant_ans=prep.instant,
        data=data, quick_answer=quick_answer, rank=rank, explain=explain,
        order=prep.order, verbatim=prep.verbatim,
        page=page, per_page=prep.per,
    ))


def cli(query: str, page: int, per: int, time_range: str) -> None:
    selected = [s.name for s in ENGINES]
    data = asyncio.run(search(query, selected, page, per, "moderate", time_range))
    print(f'\n"{query}"  {data["elapsed"]:.2f}s  {len(data["merged"])} merged from '
          f'{sum(_engine_hit_count(r) for r in data["results"] if r.ok)} raw')
    for r in data["results"]:
        state = f"{_engine_hit_count(r)} results {r.ms}ms" if r.ok else f"FAIL {r.error}"
        print(f"  {r.name:<10} {state}")
    print()
    for i, h in enumerate(data["window"], start=1):
        print(f"{i:>2}. {h.title}")
        print(f"    {h.url}")
        print(f"    [{', '.join(h.engines)}]")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("query", nargs="?")
    ap.add_argument("--cli", action="store_true")
    ap.add_argument("--page", type=int, default=1)
    ap.add_argument("--per", type=int, default=10)
    ap.add_argument("--time", default="any")
    ap.add_argument("--port", type=int, default=8952)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    if args.query:
        cli(args.query, args.page, args.per, args.time)
    else:
        globals()["BIND_HOST"] = args.host
        _check_auth_config(args.host)     # refuse to start open on a public interface
        globals()["_AUTH_CHECKED"] = True
        import uvicorn
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
