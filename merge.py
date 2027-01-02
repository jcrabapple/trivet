"""Merge layer: canonicalize URLs, then fuse ranked lists with Reciprocal Rank Fusion.

RRF is the boring reliable choice because the engines score on incomparable
scales: Exa returns a similarity float, Valyu returns relevance_score, Keenable
returns none, Brave returns its own ranking. Fusing on *rank* sidesteps the
question and rewards agreement across engines for free.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import hosts
from providers import EngineResult, Hit

TRACKING_PREFIXES = ("utm_", "mc_", "hs_", "pk_", "oly_", "vero_",
                     "__cf_chl_", "__mp_", "wpappninja", "wpmobile")
TRACKING_EXACT = {
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "igshid", "twclid", "srsltid",
    "ref", "ref_src", "referrer", "si", "spm", "vl",
    "share", "share_id", "cmpid", "campaign", "__twitter_impression",
    "utm", "trk", "highlight", "noredirect", "no_redirect",
    "test_uuid", "test_variant",
}
GIT_REF_HOSTS = ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org", "sr.ht")
GIT_REF_PATH_MARKERS = ("/-/blob/", "/-/tree/", "/-/raw/", "/-/commits/", "/-/blame/")
DEFAULT_PORTS = {"http": "80", "https": "443"}

_PCT_RE = re.compile(r"%([0-9a-fA-F]{2})")
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def _normalize_path_pct(path: str) -> str:
    """Decode RFC 3986 unreserved percent-escapes and uppercase remaining hex digits."""
    def _repl(m: re.Match[str]) -> str:
        hex_digits = m.group(1)
        ch = chr(int(hex_digits, 16))
        if ch in _UNRESERVED:
            return ch
        return f"%{hex_digits.upper()}"

    return _PCT_RE.sub(_repl, path)


def _keep_git_ref(host: str, path: str) -> bool:
    """Return True when a URL belongs to a Git host/path where ?ref= selects a revision."""
    bare = host.split(":", 1)[0] if not host.startswith("[") else host
    if any(bare == h or bare.endswith("." + h) for h in GIT_REF_HOSTS):
        return True
    if bare.startswith("gitlab."):
        return True
    return any(marker in path for marker in GIT_REF_PATH_MARKERS)


def host_of(url: str) -> str:
    """Normalized hostname without scheme, userinfo, port, trailing dot, or www."""
    return hosts.host_of(url)


def canonical_url(url: str) -> str:
    """Stable dedupe key: drop scheme drift, www, tracking params, fragments."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return url.strip()
    host = hosts.normalize_host(parts.hostname or "", strip_port=False)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port and DEFAULT_PORTS.get(parts.scheme.lower()) != str(port):
        host = f"{host}:{port}"

    path = _normalize_path_pct(parts.path or "/")
    if path.endswith("/index.html"):
        path = path[: -len("index.html")]
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"

    keep_ref = _keep_git_ref(host, path)
    kept = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        kl = k.lower()
        if not kl or kl.startswith(":~:text") or kl.startswith(TRACKING_PREFIXES):
            continue
        if kl in TRACKING_EXACT and not (kl == "ref" and keep_ref):
            continue
        kept.append((k, v))
    return urlunsplit(("https", host, path, urlencode(sorted(kept)), ""))


def _title_tokens(title: str) -> set[str]:
    """Token set for fuzzy duplicate detection across syndicated copies.

    Site-name suffixes ("... | Example News") and truncation ellipses differ
    between mirrors, so exact title hashing misses them; token-set comparison
    catches the copy without merging unrelated articles.
    """
    base = title.split(" | ")[0].split(" — ")[0].split(" - ")[0]
    norm = "".join(ch.lower() if (ch.isalnum() or ch == " ") else " " for ch in base)
    return {t for t in norm.split() if len(t) > 2 and t != "the"}


def _similar(a: set[str], b: set[str], threshold: float = 0.7) -> bool:
    if not a or not b:
        return False
    return len(a & b) / len(a | b) >= threshold


@dataclass
class MergedHit:
    title: str
    url: str
    snippet: str = ""
    engines: list[str] = field(default_factory=list)
    score: float = 0.0        # RRF fusion score
    best_rank: int = 999
    published: str | None = None
    duplicates: list[str] = field(default_factory=list)
    # per-engine provenance: [{"e": engine, "r": rank, "s": native score or None}]
    # ranking.py needs the ranks to separate "one engine loved it" from "everyone liked it"
    sources: list[dict] = field(default_factory=list)
    image_url: str = ""
    thumb_url: str = ""
    width: int = 0
    height: int = 0
    source_name: str = ""
    duration: str = ""
    channel: str = ""
    views: int | None = None

    @property
    def agreement(self) -> int:
        return len(self.engines)

    @property
    def domain(self) -> str:
        return host_of(self.url)


def merge(results: list[EngineResult], k: int = 60,
          weights: dict[str, float] | None = None,
          collapse_syndicated: bool = False) -> list[MergedHit]:
    """Fuse every successful engine's ranked list into one ordering.

    A hit seen by three engines outranks a hit seen by one, even a rank-1 single
    sighting. Consensus across independent indexes is a stronger relevance signal
    than any single vendor's score, and it costs nothing extra.
    """
    weights = weights or {}
    by_key: dict[str, MergedHit] = {}
    clusters: list[tuple[set[str], str]] = []   # (title tokens, canonical key)

    for res in results:
        if not res.ok:
            continue
        w = weights.get(res.name, 1.0)
        for hit in res.hits:
            identity = hit.image_url or hit.url
            key = canonical_url(identity)
            if collapse_syndicated and not hit.image_url and key not in by_key:
                tokens = _title_tokens(hit.title)
                for cluster_tokens, cluster_key in clusters:
                    if _similar(tokens, cluster_tokens):
                        key = cluster_key
                        break
                else:
                    clusters.append((tokens, key))
            entry = by_key.get(key)
            if entry is None:
                entry = MergedHit(title=hit.title, url=hit.url, snippet=hit.snippet,
                                  published=hit.published, image_url=hit.image_url,
                                  thumb_url=hit.thumb_url, width=hit.width,
                                  height=hit.height, source_name=hit.source_name,
                                  duration=hit.duration, channel=hit.channel,
                                  views=hit.views)
                by_key[key] = entry
            else:
                cur_id = entry.image_url or entry.url
                if cur_id != identity and identity not in entry.duplicates:
                    entry.duplicates.append(identity)
                # Prefer a dedicated CDN thumbnail over an origin-image fallback.
                if hit.thumb_url and (not entry.thumb_url or entry.thumb_url == entry.image_url):
                    if hit.thumb_url != hit.image_url or not entry.thumb_url:
                        entry.thumb_url = hit.thumb_url
                if not entry.width and hit.width:
                    entry.width, entry.height = hit.width, hit.height
            if res.name not in entry.engines:
                entry.engines.append(res.name)
                entry.sources.append({"e": res.name, "r": hit.rank, "s": hit.score})
                entry.score += w / (k + hit.rank)
            else:
                # Same engine returned two URLs that canonicalize identically: never
                # double-count RRF or fake multi-engine consensus; keep the better rank.
                for src in entry.sources:
                    if src["e"] == res.name:
                        if hit.rank < src["r"]:
                            entry.score += w / (k + hit.rank) - w / (k + src["r"])
                            src["r"] = hit.rank
                            if hit.score is not None:
                                src["s"] = hit.score
                        break
            entry.best_rank = min(entry.best_rank, hit.rank)
            if not entry.snippet and hit.snippet:
                entry.snippet = hit.snippet
            elif hit.snippet and len(entry.snippet) < 65 and len(hit.snippet) > len(entry.snippet) + 30:
                entry.snippet = hit.snippet
            if not entry.published and hit.published:
                entry.published = hit.published
            elif hit.published and entry.published and "ago" in str(entry.published).lower() and "ago" not in str(hit.published).lower():
                entry.published = hit.published
            if not entry.source_name and hit.source_name:
                entry.source_name = hit.source_name
            if not entry.duration and hit.duration:
                entry.duration = hit.duration
            if not entry.channel and hit.channel:
                entry.channel = hit.channel
            if entry.views is None and hit.views is not None:
                entry.views = hit.views
            if len(entry.title) < 12 and len(hit.title) > len(entry.title):
                entry.title = hit.title

    return sorted(by_key.values(), key=lambda h: (-h.score, h.best_rank))


def engine_consensus(results: list[EngineResult]) -> dict[str, float]:
    """Share of an engine's results that another engine also returned.

    Low consensus means that engine contributes genuine recall; high consensus
    means you are paying twice for the same index.
    """
    ok = [r for r in results if r.ok and r.hits]
    if len(ok) < 2:
        return {}
    keys = {r.name: {canonical_url(h.image_url or h.url) for h in r.hits} for r in ok}
    out = {}
    for name, mine in keys.items():
        others = set().union(*[v for n, v in keys.items() if n != name])
        out[name] = round(len(mine & others) / len(mine), 2) if mine else 0.0
    return out
