"""Capsules: bookmarkable search scopes (built-in Indie Web, Discussions, Docs & Code,
Academic, plus user-defined custom capsules stored in SQLite).

A capsule narrows search in two complementary ways:
  1. Upstream scoping (when the capsule specifies concrete domains or extra keywords),
     using native provider domain filters or compact site: clauses.
  2. Local filtering and ranking adjustments (applied after cache lookup), so Indie Web
     and custom domain rules stay exact even when a vendor ignores a filter.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import db
import domains
import smallweb

VALID_TIME_RANGES = ("", "any", "day", "week", "month", "year")
MAX_CUSTOM_DOMAINS = 100
MAX_CUSTOM_CAPSULES = 100
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_TLD_SUFFIX_RE = re.compile(r"^\.[a-z]{2,15}(?:\.[a-z]{2,10})?$")
_SUB_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,29}\.$")
_GITHUB_DISCUSSION_RE = re.compile(r"/(issues|discussions|pull|pulls)(/|$)", re.I)

# Top mainstream domains excluded upstream when querying engines in Indie Web mode.
INDIE_PROVIDER_EXCLUDES = (
    "wikipedia.org", "reddit.com", "youtube.com", "facebook.com", "instagram.com",
    "x.com", "twitter.com", "linkedin.com", "amazon.com", "medium.com",
    "forbes.com", "nytimes.com", "techcrunch.com", "theverge.com", "cnet.com",
)

# Hosts excluded locally from the Indie Web capsule (Big Tech, social networks,
# encyclopedias, corporate media, e-commerce, app stores, mega Q&A/content farms).
INDIE_EXCLUDE_HOSTS = (
    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.jp",
    "facebook.com", "fb.com", "instagram.com", "tiktok.com", "threads.net",
    "twitter.com", "x.com", "linkedin.com", "pinterest.com", "reddit.com",
    "youtube.com", "youtu.be", "vimeo.com", "twitch.tv", "spotify.com",
    "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
    "dictionary.com", "medium.com", "quora.com", "fandom.com", "imdb.com",
    "yelp.com", "tripadvisor.com", "walmart.com", "ebay.com", "target.com",
    "bestbuy.com", "etsy.com", "apple.com", "microsoft.com", "google.com",
    "meta.com", "nytimes.com", "cnn.com", "bbc.com", "bbc.co.uk",
    "theguardian.com", "reuters.com", "apnews.com", "bloomberg.com", "wsj.com",
    "washingtonpost.com", "usatoday.com", "nbcnews.com", "cbsnews.com",
    "abcnews.go.com", "foxnews.com", "forbes.com", "businessinsider.com",
    "techcrunch.com", "theverge.com", "wired.com", "arstechnica.com",
    "cnet.com", "zdnet.com", "techradar.com", "tomsguide.com", "tomshardware.com",
    "pcmag.com", "engadget.com", "mashable.com", "ign.com", "gizmodo.com",
    "lifehacker.com", "howtogeek.com", "makeuseof.com", "digitaltrends.com",
    "slashgear.com", "w3schools.com", "geeksforgeeks.org", "tutorialspoint.com",
    "stackoverflow.com", "stackexchange.com", "superuser.com", "serverfault.com",
    "askubuntu.com", "github.com", "gitlab.com", "cloudflare.com", "stripe.com",
    "redhat.com", "openai.com", "vercel.com", "dev.to", "freecodecamp.org",
)

# Dedicated indie-web / personal-blog hosting platforms (used alongside smallweb.txt).
# Multi-tenant platforms require a user subdomain (`alice.bearblog.dev`, not `bearblog.dev`).
INDIE_PLATFORM_SUFFIXES = (
    "bearblog.dev", "neocities.org", "nekoweb.org", "micro.blog",
    "mataroa.blog", "leaflet.pub", "pika.page", "omg.lol", "weblog.lol",
    "tilde.club", "tilde.team", "tilde.town", "tilde.cafe", "tilde.institute",
    "sdf.org", "srht.site", "codeberg.page", "write.as", "writeas.com",
    "blot.im", "dreamwidth.org", "blogspot.com", "github.io", "gitlab.io",
    "ghost.io", "substack.com", "wordpress.com", "buttondown.com",
    "buttondown.email", "prose.sh",
)
# Corporate/mega-org GitHub/GitLab Pages subdomains that should not earn Indie Web badges.
_INDIE_CORP_PAGES = frozenset({
    "microsoft.github.io", "google.github.io", "aws.github.io", "facebook.github.io",
    "meta.github.io", "apple.github.io", "kubernetes.github.io", "tensorflow.github.io",
    "pytorch.github.io", "openai.github.io", "cloudflare.github.io",
})

_INDIE_BLOG_PATH_RE = re.compile(
    r"/(blog|posts?|notes?|essays?|articles?|writing|journal|log|diary|thoughts|til|20[12]\d)(/|$)",
    re.I,
)
_INDIE_BLOG_SUB_RE = re.compile(r"^(blog|notes|journal|writing|log|tilde)\.", re.I)


@dataclass(frozen=True)
class Capsule:
    slug: str
    name: str
    description: str = ""
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    provider_domains: tuple[str, ...] = ()
    keywords: str = ""
    time_range: str = ""
    kind: str = "custom"          # indie | discussions | docs | academic | custom
    builtin: bool = False
    enabled: bool = True
    min_fetch: int = 0

    def effective_provider_include(self, max_domains: int = 8) -> tuple[str, ...]:
        """Concrete hostnames safe to pass as a hard upstream allowlist.

        Never returns a partial subset when the capsule has wildcard patterns
        (`.edu`, `docs.`), path-scoped extras (e.g. GitHub issues in Discussions),
        or more concrete domains than `max_domains` — otherwise upstream engines
        starve all the omitted domains.
        """
        if self.provider_domains:
            src = self.provider_domains
        else:
            src = self.include_domains
        if not src:
            return ()
        if self.kind in ("discussions", "docs", "academic") and not self.provider_domains:
            return ()
        out: list[str] = []
        for entry in src:
            if entry.startswith(".") or entry.endswith("."):
                # Wildcard pattern present: cannot hard-restrict upstream to concrete hosts.
                return ()
            if entry not in out:
                out.append(entry)
            if len(out) > max_domains:
                # Too many domains for upstream site: clauses: fetch broadly & filter locally.
                return ()
        return tuple(out)

    def effective_provider_exclude(self, max_domains: int = 10) -> tuple[str, ...]:
        out: list[str] = []
        for entry in self.exclude_domains:
            if entry.startswith(".") or entry.endswith("."):
                continue
            if entry not in out:
                out.append(entry)
            if len(out) >= max_domains:
                break
        return tuple(out)

    def effective_query(self, query: str) -> str:
        kw = self.keywords.strip()
        if not kw:
            return query
        if kw.lower() in query.lower():
            return query
        return f"{query} {kw}".strip()

    def cache_signature(self) -> str:
        """Stable cache-key component capturing everything sent upstream."""
        raw = json.dumps([
            self.slug,
            self.kind,
            list(self.effective_provider_include()),
            list(self.effective_provider_exclude()),
            self.keywords.strip().lower(),
            self.min_fetch,
        ])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


BUILTINS: tuple[Capsule, ...] = (
    Capsule(
        slug="indie",
        name="Indie Web",
        description="Personal blogs, essays, and independent websites — prioritizing the Indie Web directory and excluding Big Tech, social media, and corporate publishers.",
        exclude_domains=INDIE_PROVIDER_EXCLUDES,
        kind="indie",
        builtin=True,
        min_fetch=30,
    ),
    Capsule(
        slug="discussions",
        name="Discussions",
        description="Human threads on forums, Reddit, Hacker News, Lobsters, Stack Exchange, and GitHub issues.",
        include_domains=(
            "reddit.com", "news.ycombinator.com", "lobste.rs", "lemmy.world",
            "lemmy.ml", "beehaw.org", "tildes.net", "stackexchange.com",
            "stackoverflow.com", "superuser.com", "serverfault.com", "askubuntu.com",
            "discuss.python.org", "users.rust-lang.org", "discourse.org",
            "forum.", "forums.", "community.", "discuss.", "discussions.",
        ),
        provider_domains=(),
        kind="discussions",
        builtin=True,
        min_fetch=30,
    ),
    Capsule(
        slug="docs",
        name="Docs & Code",
        description="Official documentation, source repositories, man pages, RFCs, and package registries.",
        include_domains=(
            "github.com", "gitlab.com", "codeberg.org", "sr.ht",
            "docs.python.org", "python.org", "developer.mozilla.org",
            "doc.rust-lang.org", "docs.rs", "rust-lang.org", "go.dev", "pkg.go.dev",
            "nodejs.org", "man7.org", "ss64.com", "rfc-editor.org", "w3.org",
            "wiki.archlinux.org", "postgresql.org", "sqlite.org", "kubernetes.io",
            "docs.docker.com", "podman.io", "systemd.io", "kernel.org",
            "readthedocs.io", "readthedocs.org", "devdocs.io",
            "pypi.org", "crates.io", "npmjs.com",
            "docs.", "developer.", "api.", "reference.",
        ),
        provider_domains=(),
        kind="docs",
        builtin=True,
        min_fetch=30,
    ),
    Capsule(
        slug="academic",
        name="Academic",
        description="Papers, preprints, standards, and educational or scientific reference sites.",
        include_domains=(
            "arxiv.org", "pubmed.ncbi.nlm.nih.gov", "ncbi.nlm.nih.gov",
            "semanticscholar.org", "scholar.google.com", "acm.org", "ieee.org",
            "nature.com", "science.org", "plos.org", "biorxiv.org", "medrxiv.org",
            "ssrn.com", "jstor.org", "springer.com", "sciencedirect.com",
            "wiley.com", "oup.com", "cambridge.org", "wikipedia.org",
            ".edu", ".gov", ".ac.uk",
        ),
        provider_domains=(),
        kind="academic",
        builtin=True,
        min_fetch=30,
    ),
)

BUILTINS_BY_SLUG: dict[str, Capsule] = {c.slug: c for c in BUILTINS}


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS capsules (
            slug            TEXT PRIMARY KEY,
            name            TEXT NOT NULL,
            description     TEXT NOT NULL DEFAULT '',
            include_domains TEXT NOT NULL DEFAULT '[]',
            exclude_domains TEXT NOT NULL DEFAULT '[]',
            keywords        TEXT NOT NULL DEFAULT '',
            time_range      TEXT NOT NULL DEFAULT '',
            enabled         INTEGER NOT NULL DEFAULT 1,
            updated_at      REAL NOT NULL
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS capsule_builtin_state (
            slug    TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 1
        )""")


def _conn():
    return db.open_db("capsules", _init_schema)


def slugify(raw: str) -> str:
    text = re.sub(r"[^a-z0-9_-]+", "-", (raw or "").strip().lower()).strip("-_")
    return text[:32]


def parse_domain_list(raw: str) -> tuple[str, ...]:
    """Parse newline/comma/space-separated domain rules (host, .tld, or sub.)."""
    out: list[str] = []
    for token in re.split(r"[\s,;]+", raw or ""):
        token = token.strip().lower()
        if not token or token.startswith("#"):
            continue
        if _TLD_SUFFIX_RE.match(token) or _SUB_PREFIX_RE.match(token):
            cand = token
        else:
            cand = domains.normalize_domain(token)
        if cand and cand not in out:
            out.append(cand)
            if len(out) >= MAX_CUSTOM_DOMAINS:
                break
    return tuple(out)


def _builtin_states() -> dict[str, bool]:
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT slug, enabled FROM capsule_builtin_state"
            ).fetchall()
    except sqlite3.Error:
        return {}
    return {slug: bool(en) for slug, en in rows}


def _load_custom() -> list[Capsule]:
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT slug, name, description, include_domains, exclude_domains, "
                "keywords, time_range, enabled FROM capsules ORDER BY lower(name), slug"
            ).fetchall()
    except sqlite3.Error:
        return []
    out: list[Capsule] = []
    for slug, name, desc, inc_raw, exc_raw, kw, tr, en in rows:
        if slug in BUILTINS_BY_SLUG:
            continue
        try:
            inc = tuple(str(x) for x in json.loads(inc_raw or "[]") if isinstance(x, str))
        except ValueError:
            inc = ()
        try:
            exc = tuple(str(x) for x in json.loads(exc_raw or "[]") if isinstance(x, str))
        except ValueError:
            exc = ()
        out.append(Capsule(
            slug=slug,
            name=name,
            description=desc or "",
            include_domains=inc,
            exclude_domains=exc,
            keywords=kw or "",
            time_range=tr if tr in VALID_TIME_RANGES else "",
            kind="custom",
            builtin=False,
            enabled=bool(en),
        ))
    return out


def list_all(*, include_disabled: bool = True) -> list[Capsule]:
    """Return built-in capsules followed by custom capsules."""
    states = _builtin_states()
    builtins_out = [
        Capsule(
            slug=c.slug, name=c.name, description=c.description,
            include_domains=c.include_domains, exclude_domains=c.exclude_domains,
            provider_domains=c.provider_domains, keywords=c.keywords,
            time_range=c.time_range, kind=c.kind, builtin=True,
            enabled=states.get(c.slug, True), min_fetch=c.min_fetch,
        )
        for c in BUILTINS
    ]
    custom_out = _load_custom()
    combined = builtins_out + custom_out
    if not include_disabled:
        combined = [c for c in combined if c.enabled]
    return combined


def get(slug: str) -> Capsule | None:
    key = (slug or "").strip().lower()
    if not key:
        return None
    for c in list_all(include_disabled=True):
        if c.slug == key:
            return c
    return None


def save_custom(*, name: str, slug: str = "", description: str = "",
                include_raw: str = "", exclude_raw: str = "",
                keywords: str = "", time_range: str = "",
                enabled: bool = True) -> Capsule:
    clean_name = " ".join((name or "").split())[:60]
    if not clean_name:
        raise ValueError("Capsule name is required.")
    clean_slug = slugify(slug) if slug.strip() else slugify(clean_name)
    if not clean_slug or not _SLUG_RE.match(clean_slug):
        raise ValueError("Slug must start with a letter or number (a-z, 0-9, -, _).")
    if clean_slug in BUILTINS_BY_SLUG:
        raise ValueError(f"'{clean_slug}' is reserved for a built-in capsule.")
    inc = parse_domain_list(include_raw)
    exc = parse_domain_list(exclude_raw)
    kw = " ".join((keywords or "").split())[:120]
    if not (inc or exc or kw):
        raise ValueError("Add at least one included domain, excluded domain, or keyword.")
    tr = time_range if time_range in VALID_TIME_RANGES else ""
    desc = " ".join((description or "").split())[:200]
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO capsules "
            "(slug, name, description, include_domains, exclude_domains, keywords, "
            "time_range, enabled, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (clean_slug, clean_name, desc, json.dumps(list(inc)),
             json.dumps(list(exc)), kw, tr, 1 if enabled else 0, time.time()),
        )
    return Capsule(
        slug=clean_slug, name=clean_name, description=desc,
        include_domains=inc, exclude_domains=exc, keywords=kw,
        time_range=tr, kind="custom", builtin=False, enabled=enabled,
    )


def delete_custom(slug: str) -> bool:
    key = (slug or "").strip().lower()
    if not key or key in BUILTINS_BY_SLUG:
        return False
    with _conn() as conn:
        cur = conn.execute("DELETE FROM capsules WHERE slug = ?", (key,))
        return cur.rowcount > 0


def set_enabled(slug: str, enabled: bool) -> bool:
    key = (slug or "").strip().lower()
    if not key:
        return False
    with _conn() as conn:
        if key in BUILTINS_BY_SLUG:
            conn.execute(
                "INSERT OR REPLACE INTO capsule_builtin_state (slug, enabled) VALUES (?, ?)",
                (key, 1 if enabled else 0),
            )
            return True
        cur = conn.execute(
            "UPDATE capsules SET enabled = ?, updated_at = ? WHERE slug = ?",
            (1 if enabled else 0, time.time(), key),
        )
        return cur.rowcount > 0


def count() -> dict[str, int]:
    all_caps = list_all(include_disabled=True)
    return {
        "builtin": sum(1 for c in all_caps if c.builtin),
        "custom": sum(1 for c in all_caps if not c.builtin),
        "enabled": sum(1 for c in all_caps if c.enabled),
    }


# ------------------------------------------------------------ hit matching
def _host_matches_pattern(host: str, pattern: str) -> bool:
    if not host or not pattern:
        return False
    if pattern.startswith("."):
        return host.endswith(pattern)
    if pattern.endswith("."):
        # Subdomain prefix (e.g. `docs.`, `forum.`, `reference.`): must leave a
        # registrable domain behind so `reference.com` does not match `reference.`.
        if host.startswith(pattern) and "." in host[len(pattern):]:
            return True
        idx = host.find("." + pattern)
        return idx >= 0 and "." in host[idx + 1 + len(pattern):]
    return host == pattern or host.endswith("." + pattern)


def _clean_host(host: str, url: str = "") -> str:
    h = (host or "").strip().lower()
    if not h and url:
        try:
            h = (urlsplit(url).hostname or "").lower()
        except ValueError:
            h = ""
    else:
        if "@" in h:
            h = h.rsplit("@", 1)[-1]
        h = h.split(":")[0]
    h = h.rstrip(".")
    return h[4:] if h.startswith("www.") else h


def is_indie_hit(host: str, url: str = "") -> tuple[bool, bool]:
    """Return (matches_indie_web, in_smallweb_dataset)."""
    h = _clean_host(host, url)
    if not h:
        return False, False
    if h in _INDIE_CORP_PAGES or any(_host_matches_pattern(h, ex) for ex in INDIE_EXCLUDE_HOSTS):
        return False, False
    if smallweb.is_small(h):
        return True, True
    if any(h.endswith("." + suf) for suf in INDIE_PLATFORM_SUFFIXES):
        return True, False
    path = urlsplit(url).path if url else ""
    if path.startswith("/~") and len(path) > 2:
        return True, False
    return False, False


def is_indie_blog_shape(host: str, url: str = "") -> bool:
    """Heuristics for personal blog subdomains or paths on non-excluded independent hosts."""
    h = _clean_host(host, url)
    if not h or any(_host_matches_pattern(h, ex) for ex in INDIE_EXCLUDE_HOSTS):
        return False
    if _INDIE_BLOG_SUB_RE.match(h):
        return True
    path = urlsplit(url).path if url else ""
    return bool(_INDIE_BLOG_PATH_RE.search(path))


def matches_hit(capsule: Capsule, host: str, url: str = "") -> bool:
    """Return True when a candidate URL belongs inside the given capsule."""
    h = _clean_host(host, url)
    if not h:
        return False

    if capsule.kind == "indie":
        # Exclude Big Tech, social platforms, corporate publishers, and encyclopedias;
        # keep all independent human sites and strongly boost verified Indie Web blogs in ranking.
        return not any(_host_matches_pattern(h, ex) for ex in INDIE_EXCLUDE_HOSTS)

    if capsule.exclude_domains and any(_host_matches_pattern(h, ex) for ex in capsule.exclude_domains):
        return False

    path = urlsplit(url).path.lower() if url else ""
    if capsule.kind == "discussions":
        if h in ("github.com", "gitlab.com"):
            return bool(_GITHUB_DISCUSSION_RE.search(path))
        return any(_host_matches_pattern(h, pat) for pat in capsule.include_domains)

    if capsule.kind == "docs":
        if h in ("github.com", "gitlab.com") and _GITHUB_DISCUSSION_RE.search(path):
            return False
        return any(_host_matches_pattern(h, pat) for pat in capsule.include_domains)

    if capsule.include_domains:
        return any(_host_matches_pattern(h, pat) for pat in capsule.include_domains)
    return True
