"""Domain reputation: mark results that live on ad, tracker, malware or spam hosts.

Three sources, cheapest and most specific first:

1. A local override file (`~/.config/trivet/domains.json`) for domains you want
   flagged or allowed, including content farms the DNS lists do not cover.
2. AdGuard Home's filtering engine over its own lists. This is the good one: it
   already holds AdGuard DNS filter, Hagezi Multi Pro (ads/tracking/telemetry) and
   Hagezi Threat Intelligence (malware/phishing), ~1.7M rules, maintained upstream.
   A host is "malware" if the threat-intel list matched, otherwise "ads".
3. Structural heuristics for SEO-shaped hostnames, which no DNS list can know.

A blocklist hit is evidence about the *host*, not proof the page is worthless: a
vendor blog on a flagged CDN should not be buried. Penalties are moderate and the
UI shows the reason, so a wrong call is visible instead of silent.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

import httpx

# Optional: point these at any AdGuard Home instance to use its filter lists as a
# reputation source. Unset means reputation falls back to the local lists and the
# structural heuristics only.
AGH_URL = os.environ.get("TRIVET_ADGUARD_URL", "").rstrip("/")
AGH_PASSWORD_FILE = os.path.expanduser(
    os.environ.get("TRIVET_ADGUARD_PASSWORD_FILE", "~/.config/trivet/adguard-password"))
OVERRIDE_FILE = os.path.expanduser("~/.config/trivet/domains.json")
DB_PATH = os.path.expanduser(os.environ.get("TRIVET_DB", "~/.cache/trivet/cache.db"))
CACHE_TTL = 7 * 86400          # reputation changes slowly; a week is plenty
CHECK_TIMEOUT = 1.2

# categories, ordered by severity; anything not listed is "none"
CATEGORIES = ("malware", "spam", "suspicious", "ads", "none", "unknown")

# user-defined per-domain ranking rules persisted in SQLite
RULE_ACTIONS = ("block", "lower", "raise", "pin")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

SPAM_HOST_RE = re.compile(
    r"(best|top|review|guide|cheap|deal)s?\d{4}"
    r"|\d{4}(best|top|review|guide|deals?)"
    r"|(^|\.)(coupon|coupons|deals?|discount)s?[a-z0-9-]*\.(com|net|info)$", re.I)


@dataclass
class Reputation:
    domain: str
    category: str = "unknown"     # malware | spam | suspicious | ads | none | unknown
    detail: str = ""              # filter or rule that matched
    source: str = ""              # adguard | list | heuristic

    @property
    def flagged(self) -> bool:
        return self.category in ("malware", "spam", "suspicious", "ads")


def _harden(path: str) -> None:
    """Keep the SQLite database and WAL sidecars owner-only (0600)."""
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(path + suffix, 0o600)
        except OSError:
            pass


def _conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    _harden(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=3000")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS domain_rep (
            domain     TEXT PRIMARY KEY,
            category   TEXT NOT NULL,
            detail     TEXT NOT NULL,
            source     TEXT NOT NULL,
            checked_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS domain_rules (
            domain     TEXT PRIMARY KEY,
            action     TEXT NOT NULL CHECK (action IN ('block', 'lower', 'raise', 'pin')),
            updated_at REAL NOT NULL
        );
    """)
    _harden(DB_PATH)
    return conn


def normalize_domain(raw: str) -> str:
    """Normalize a user-submitted domain or URL to a lowercase host without www.

    Strips schemes, paths, query strings, fragments, ports, trailing dots, and
    leading ``www.``. Raises ``ValueError`` with a user-facing message for invalid
    hostnames.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("Enter a domain name (for example, example.com).")
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in text):
        raise ValueError("Invalid domain name: whitespace and control characters are not allowed.")
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https"):
            raise ValueError("Invalid domain name: only http/https URLs or bare hostnames are accepted.")
    elif text.startswith("//"):
        parts = urlsplit(text)
    else:
        parts = urlsplit("http://" + text)
    if parts.username or parts.password:
        raise ValueError("Invalid domain name: credentials are not allowed.")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("Invalid domain name: malformed port or hostname.") from exc
    host = (parts.hostname or "").lower().rstrip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    if not host or len(host) > 253 or "." not in host:
        raise ValueError("Invalid domain name: enter a full domain like example.com.")
    labels = host.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError("Invalid domain name: use letters, numbers, hyphens, and dots only.")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError("Invalid domain name: top-level domain must be at least two letters.")
    return host


def get_domain_rules() -> dict[str, str]:
    """Return all saved SQLite domain rules as {domain: action}."""
    try:
        with _conn() as conn:
            rows = conn.execute("SELECT domain, action FROM domain_rules").fetchall()
    except sqlite3.Error:
        return {}
    return {domain: action for domain, action in rows if action in RULE_ACTIONS}


def list_domain_rules() -> list[dict[str, Any]]:
    """Return all saved SQLite domain rules with timestamps for UI management."""
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT domain, action, updated_at FROM domain_rules "
                "ORDER BY updated_at DESC, domain ASC"
            ).fetchall()
    except sqlite3.Error:
        return []
    return [{"domain": d, "action": a, "updated_at": float(ts)}
            for d, a, ts in rows if a in RULE_ACTIONS]


def set_domain_rule(raw_domain: str, action: str) -> tuple[str, str | None]:
    """Persist a domain rule, or delete it when action is 'normal'."""
    domain = normalize_domain(raw_domain)
    act = (action or "").strip().lower()
    if act == "normal":
        delete_domain_rule(domain)
        return domain, None
    if act not in RULE_ACTIONS:
        raise ValueError("Invalid rule action. Choose block, lower, normal, raise, or pin.")
    now = time.time()
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO domain_rules (domain, action, updated_at) VALUES (?, ?, ?)",
            (domain, act, now),
        )
    return domain, act


def delete_domain_rule(raw_domain: str) -> str:
    """Remove any saved SQLite rule for a domain."""
    domain = normalize_domain(raw_domain)
    with _conn() as conn:
        conn.execute("DELETE FROM domain_rules WHERE domain = ?", (domain,))
    return domain


def match_domain_rule_detail(host: str, rules: dict[str, str] | None) -> tuple[str | None, str]:
    """Return (action, matched_domain) using most-specific host/parent-domain match."""
    if not host or not rules:
        return None, ""
    h = host.lower().strip(".")
    if h.startswith("www.") and h.count(".") >= 2:
        h = h[4:]
    while True:
        if h in rules:
            return rules[h], h
        dot = h.find(".")
        if dot == -1:
            return None, ""
        h = h[dot + 1:]


def match_domain_rule(host: str, rules: dict[str, str] | None) -> str | None:
    """Return the most-specific saved rule action for host, or None."""
    action, _ = match_domain_rule_detail(host, rules)
    return action


SEED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data/domains.json")


def _read_list(path: str) -> dict[str, list[str]]:
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return {k: [str(d).lower() for d in data.get(k, [])]
            for k in ("allow", "spam", "suspicious")}


def load_overrides() -> dict[str, Any]:
    """Seed list first, then the user's file. Lists are unioned; `allow` wins later."""
    merged: dict[str, set[str]] = {"allow": set(), "spam": set(), "suspicious": set()}
    for path in (SEED_FILE, OVERRIDE_FILE):
        for key, values in _read_list(path).items():
            merged[key].update(values)
    return {k: sorted(v) for k, v in merged.items()}


def _matches(host: str, domains: Iterable[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _agh_password() -> str:
    try:
        return open(AGH_PASSWORD_FILE).read().strip()
    except OSError:
        return ""


def _filter_names(status: dict) -> dict[int, str]:
    return {f.get("id"): f.get("name", "") for f in (status.get("filters") or [])}


class ReputationService:
    def __init__(self) -> None:
        self._mem: dict[str, Reputation] = {}
        self._filter_names: dict[int, str] = {}

    # ------------------------------------------------------------- cache layer
    def _cached(self, domain: str) -> Reputation | None:
        if domain in self._mem:
            return self._mem[domain]
        try:
            with _conn() as conn:
                row = conn.execute(
                    "SELECT category, detail, source, checked_at FROM domain_rep"
                    " WHERE domain = ?", (domain,)).fetchone()
        except sqlite3.Error:
            return None
        if not row or time.time() - row[3] > CACHE_TTL:
            return None
        rep = Reputation(domain, row[0], row[1], row[2])
        self._mem[domain] = rep
        return rep

    def _store(self, reps: list[Reputation]) -> None:
        if not reps:
            return
        now = time.time()
        try:
            with _conn() as conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO domain_rep (domain, category, detail, source,"
                    " checked_at) VALUES (?,?,?,?,?)",
                    [(r.domain, r.category, r.detail, r.source, now) for r in reps])
        except sqlite3.Error:
            pass
        for r in reps:
            self._mem[r.domain] = r

    # ---------------------------------------------------------------- checking
    def _from_overrides(self, host: str, ov: dict[str, Any]) -> Reputation | None:
        if _matches(host, ov["allow"]):
            return Reputation(host, "none", "local allowlist", "list")
        if _matches(host, ov["spam"]):
            return Reputation(host, "spam", "local spam list", "list")
        if _matches(host, ov["suspicious"]):
            return Reputation(host, "suspicious", "local suspicious list", "list")
        return None

    def _host_heuristic(self, host: str) -> Reputation | None:
        if SPAM_HOST_RE.search(host):
            return Reputation(host, "spam", "SEO-shaped hostname", "heuristic")
        # Warez and link-selling hosts: no DNS list covers these because they are not
        # ad servers. Match only unambiguous tokens on the host (there is no legitimate
        # "keygen.com").
        if re.search(r"(keygen|warez|nulled|serialz)", host):
            return Reputation(host, "suspicious", "warez-shaped hostname", "heuristic")
        if re.search(r"(backlink|linkfarm|link-building)", host):
            return Reputation(host, "suspicious", "link-selling hostname", "heuristic")
        return None

    def _path_heuristic(self, host: str, url: str = "") -> Reputation | None:
        # Path-scoped warez match: never cached in domain_rep, so a single bad URL
        # on a shared host (e.g. github.com, reddit.com) cannot poison the host.
        path = urlsplit(url).path.lower() if url else ""
        if path and re.search(r"(crack|keygen|activator)", host + path) and re.search(
                r"(download|free|crack|keygen|activator)", path):
            return Reputation(host, "suspicious", "warez page pattern", "heuristic")
        return None

    def _heuristic(self, host: str, url: str = "") -> Reputation | None:
        return self._host_heuristic(host) or self._path_heuristic(host, url)

    async def _agh_lookup(self, client: httpx.AsyncClient, password: str,
                          host: str) -> Reputation | None:
        """Ask AdGuard Home which filter (if any) blocks this host."""
        if not AGH_URL:
            return None          # no instance configured: local lists and heuristics only
        try:
            r = await client.get(f"{AGH_URL}/control/filtering/check_host",
                                 params={"name": host},
                                 auth=("admin", password),
                                 timeout=CHECK_TIMEOUT)
            data = r.json()
        except Exception:  # noqa: BLE001 - reputation must never break a search
            return None
        if not str(data.get("reason", "")).lower().startswith("filtered"):
            return Reputation(host, "none", "", "adguard")
        fid = data.get("filter_id") or 0
        name = self._filter_names.get(fid, "")
        if "threat" in name.lower() or "malware" in name.lower() or "phishing" in name.lower():
            return Reputation(host, "malware", name or data.get("rule", ""), "adguard")
        return Reputation(host, "ads", name or data.get("rule", ""), "adguard")

    async def check_many(self, urls: Iterable[str]) -> dict[str, Reputation]:
        """Resolve reputation for a page's results, keyed by host, cache-first.

        Takes URLs rather than hosts so path-sensitive heuristics (warez download
        pages) can see the path; the cache and the resolver are host-scoped.
        """
        sample: dict[str, str] = {}
        for u in urls:
            if not u:
                continue
            host = urlsplit(u).netloc.lower()
            host = host[4:] if host.startswith("www.") else host
            sample.setdefault(host, u)
        unique = list(sample)
        out: dict[str, Reputation] = {}
        pending: list[str] = []

        overrides = load_overrides()
        for host in unique:
            # local lists are authoritative and free, so they precede the cache:
            # a domain added to the list must take effect even if AGH said "none"
            # last week and that answer is still cached.
            decided = self._from_overrides(host, overrides)
            if decided:
                out[host] = decided
                self._store([decided])
                continue
            cached = self._cached(host)
            if cached:
                out[host] = cached
                continue
            heuristic = self._host_heuristic(host)
            if heuristic:
                out[host] = heuristic
                self._store([heuristic])
                continue
            path_heuristic = self._path_heuristic(host, sample.get(host, ""))
            if path_heuristic:
                out[host] = path_heuristic
                continue
            pending.append(host)

        if not pending:
            return out

        password = _agh_password()
        if not password:
            for host in pending:
                out[host] = Reputation(host, "unknown", "no AdGuard credentials", "")
            return out

        async with httpx.AsyncClient() as client:
            try:
                status = (await client.get(f"{AGH_URL}/control/filtering/status",
                                           auth=("admin", password),
                                           timeout=CHECK_TIMEOUT)).json()
                self._filter_names = _filter_names(status)
            except Exception:  # noqa: BLE001
                self._filter_names = {}

            results = await _gather_limited(
                [self._agh_lookup(client, password, h) for h in pending], limit=8)

        fresh: list[Reputation] = []
        for host, rep in zip(pending, results):
            rep = rep or Reputation(host, "unknown", "AdGuard unreachable", "")
            out[host] = rep
            if rep.category != "unknown":
                fresh.append(rep)
        self._store(fresh)
        return out


async def _gather_limited(coros: list, limit: int) -> list:
    """Run lookups with a small concurrency cap: the resolver is a local service."""
    import asyncio
    sem = asyncio.Semaphore(limit)

    async def one(coro):
        async with sem:
            return await coro

    return await asyncio.gather(*(one(c) for c in coros))


SERVICE = ReputationService()


async def check_domains(urls: Iterable[str]) -> dict[str, Reputation]:
    return await SERVICE.check_many(urls)
