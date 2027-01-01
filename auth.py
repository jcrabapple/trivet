"""Session cookies so the browser stops asking for Basic auth on every visit.

HTTP Basic has no logout, cannot be remembered reliably by every browser, and
re-prompts after a restart or in a private window. This module issues a signed
cookie instead:

    ms_session = base64(user|expiry) . hmac_sha256(secret, that string)

The secret lives in the unit's EnvironmentFile, so a restart does not invalidate
existing sessions, and a cookie cannot be forged without reading that file. Basic
auth stays supported for curl and scripts, which is what the generated API tokens
of the world would otherwise be for.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time

import db

COOKIE_NAME = "tv_session"
DEFAULT_DAYS = 90
MAX_FAILURES = 10
FAILURE_WINDOW = 15 * 60


SECRET_FILE = os.path.expanduser(
    os.environ.get("TRIVET_SESSION_SECRET_FILE", "~/.config/trivet/session-secret"))
_MEM_SECRET: str = ""
_SECRET_CACHE: tuple[tuple[str, ...], str] | None = None


def _secret_candidates() -> list[str]:
    primary = os.path.expanduser(
        os.environ.get("TRIVET_SESSION_SECRET_FILE", SECRET_FILE)
    )
    out = [primary]
    db_file = db.db_path()
    cache_secret = os.path.join(os.path.dirname(os.path.abspath(db_file)), "session-secret")
    if cache_secret not in out:
        out.append(cache_secret)
    return out


def session_secret() -> str:
    """The cookie signing secret.

    Explicit configuration wins. Otherwise a secret is generated once and kept at
    `~/.config/trivet/session-secret` (0600) — falling back to `~/.cache/trivet/session-secret`
    under read-only home directories, and memoized in memory if neither path is writable.
    """
    global _MEM_SECRET, _SECRET_CACHE
    configured = os.environ.get("TRIVET_SESSION_SECRET", "").strip()
    if configured:
        return configured
    candidates = _secret_candidates()
    cache_key = tuple(candidates)
    cached = _SECRET_CACHE
    if cached is not None and cached[0] == cache_key:
        return cached[1]
    for path in candidates:
        try:
            with open(path) as fh:
                existing = fh.read().strip()
                if existing:
                    _SECRET_CACHE = (cache_key, existing)
                    return existing
        except OSError:
            continue
    if _MEM_SECRET:
        _SECRET_CACHE = (cache_key, _MEM_SECRET)
        return _MEM_SECRET
    generated = secrets.token_urlsafe(48)
    for path in candidates:
        try:
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(generated)
            print(f"WARNING: no TRIVET_SESSION_SECRET set; generated one at {path}",
                  file=__import__("sys").stderr, flush=True)
            _SECRET_CACHE = (cache_key, generated)
            return generated
        except OSError:
            continue
    _MEM_SECRET = generated
    _SECRET_CACHE = (cache_key, generated)
    return generated


def session_days() -> int:
    try:
        return max(1, int(os.environ.get("TRIVET_SESSION_DAYS", DEFAULT_DAYS)))
    except ValueError:
        return DEFAULT_DAYS


def _sign(payload: bytes, secret: str) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def issue_token(user: str, days: int | None = None) -> str:
    secret = session_secret()
    if not secret:
        return ""
    now = int(time.time())
    exp = now + (days or session_days()) * 86400
    payload = f"{user}|{exp}|{now}".encode()
    return f"{base64.urlsafe_b64encode(payload).decode().rstrip('=')}.{_sign(payload, secret)}"


def verify_token(token: str) -> str | None:
    """Return the user when the token is intact and unexpired, else None."""
    secret = session_secret()
    if not secret or not token or "." not in token:
        return None
    blob, _, sig = token.rpartition(".")
    try:
        padded = blob + "=" * (-len(blob) % 4)
        payload = base64.urlsafe_b64decode(padded.encode())
    except (ValueError, TypeError):
        return None
    if not hmac.compare_digest(_sign(payload, secret), sig):
        return None
    try:
        user, exp, issued = payload.decode().rsplit("|", 2)
        if int(exp) < time.time():
            return None
        # TRIVET_SESSION_EPOCH: bump it to evict every existing session without
        # touching the secret that also protects stored API keys
        try:
            epoch = int(os.environ.get("TRIVET_SESSION_EPOCH", "0") or 0)
        except ValueError:
            epoch = 0
        if int(issued) < epoch:
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    return user


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def suggest_token() -> str:
    """Scoped, revocable HMAC token for browser search-bar suggestions (OpenSearch)."""
    secret = session_secret()
    if not secret:
        return ""
    try:
        epoch = str(int(os.environ.get("TRIVET_SESSION_EPOCH", "0") or 0))
    except ValueError:
        epoch = "0"
    key = b"trivet-suggest-v1:" + secret.encode()
    return hmac.new(key, f"opensearch:{epoch}".encode(), hashlib.sha256).hexdigest()[:32]


def verify_suggest_token(token: str) -> bool:
    if not token:
        return False
    expected = suggest_token()
    return bool(expected) and hmac.compare_digest(token, expected)


def feed_token() -> str:
    """Scoped, revocable HMAC token for RSS feed polling on protected instances."""
    secret = session_secret()
    if not secret:
        return ""
    try:
        epoch = str(int(os.environ.get("TRIVET_SESSION_EPOCH", "0") or 0))
    except ValueError:
        epoch = "0"
    key = b"trivet-feed-v1:" + secret.encode()
    return hmac.new(key, f"rss:{epoch}".encode(), hashlib.sha256).hexdigest()[:32]


def verify_feed_token(token: str) -> bool:
    if not token:
        return False
    expected = feed_token()
    return bool(expected) and hmac.compare_digest(token, expected)


# ---------------------------------------------------------- login throttling
_failures: dict[str, list[float]] = {}
MAX_TRACKED_IPS = 4096


def failures_for(ip: str) -> int:
    now = time.time()
    prev = _failures.get(ip)
    if not prev:
        return 0
    recent = [t for t in prev if now - t < FAILURE_WINDOW]
    if recent:
        _failures[ip] = recent
    else:
        _failures.pop(ip, None)
    return len(recent)


def blocked(ip: str) -> bool:
    return failures_for(ip) >= MAX_FAILURES


def record_failure(ip: str) -> None:
    now = time.time()
    recent = [t for t in _failures.get(ip, []) if now - t < FAILURE_WINDOW]
    recent.append(now)
    _failures[ip] = recent
    if len(_failures) > MAX_TRACKED_IPS:
        # Prune expired entries first, then evict lowest-severity / oldest-activity IPs
        # so an attacker flooding spoofed IPs cannot evict actively blocked ones.
        for key in [k for k, v in _failures.items() if not v or now - v[-1] > FAILURE_WINDOW]:
            _failures.pop(key, None)
        if len(_failures) > MAX_TRACKED_IPS:
            overflow = len(_failures) - MAX_TRACKED_IPS
            victims = sorted(_failures.items(), key=lambda kv: (len(kv[1]), kv[1][-1]))[:overflow]
            for key, _ in victims:
                _failures.pop(key, None)


def clear_failures(ip: str) -> None:
    _failures.pop(ip, None)
