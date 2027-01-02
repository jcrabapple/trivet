"""Merge layer: canonicalize URLs, then fuse ranked lists with Reciprocal Rank Fusion.

RRF is the boring reliable choice because the engines score on incomparable
scales: Exa returns a similarity float, Valyu returns relevance_score, Keenable
returns none, Brave returns its own ranking. Fusing on *rank* sidesteps the
question and rewards agreement across engines for free.
"""
from __future__ import annotations

from dataclasses import dataclass, field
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
DEFAULT_PORTS = {"http": "80", "https": "443"}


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

    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    if path.endswith("/index.html"):
        path = path[: -len("index.html")]

    kept = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        kl = k.lower()
        if not kl or kl.startswith(":~:text") or kl in TRACKING_EXACT or kl.startswith(TRACKING_PREFIXES):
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


def _url_key(url: str) -> tuple[int, int, str]:
    """Prefer HTTPS, shorter/cleaner URLs (fewer tracking/www artifacts), then lexicographical."""
    return (0 if url.lower().startswith("https://") else 1, len(url), url)


def _title_key(title: str) -> tuple[int, int, int, str]:
    """Prefer non-empty titles >= 12 chars, fuller titles up to 120 chars, then lexicographical."""
    return (0 if title else 1, 0 if len(title) >= 12 else 1, -min(len(title), 120), title)


def _snippet_key(snippet: str) -> tuple[int, int, int, str]:
    """Prefer non-empty snippets >= 65 chars, fuller snippets up to 240 chars, then lexicographical."""
    return (0 if snippet else 1, 0 if len(snippet) >= 65 else 1, -min(len(snippet), 240), snippet)


def _published_key(published: str) -> tuple[int, int, str]:
    """Prefer absolute timestamps over relative 'ago' strings, more specific first, then lexicographical."""
    text = str(published)
    return (1 if "ago" in text.lower() else 0, -len(text), text)


def _text_field_key(val: str) -> tuple[int, str]:
    """Prefer fuller non-empty metadata strings, then lexicographical."""
    return (-len(val), val)


def _dims_key(width: int, height: int) -> tuple[int, int, int, int]:
    """Prefer valid positive dimensions and higher pixel area, keeping width/height paired."""
    return (1 if (width > 0 and height > 0) else 0, width * height, width, height)


def _thumb_key(thumb_url: str, key: str, engine_name: str) -> tuple[int, int, str, str]:
    """Prefer dedicated CDN thumbnails over origin-image fallbacks, HTTPS, then (engine, url)."""
    is_origin_fallback = 1 if canonical_url(thumb_url) == key else 0
    is_https = 0 if thumb_url.lower().startswith("https://") else 1
    return (is_origin_fallback, is_https, engine_name, thumb_url)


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
    seen_identities: dict[str, set[str]] = {}
    thumb_best: dict[str, tuple[int, int, str, str]] = {}
    clusters: list[tuple[set[str], str]] = []   # (title tokens, canonical key)

    ok_results = sorted((r for r in results if r.ok), key=lambda r: r.name)
    for res in ok_results:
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
            hit_title = hit.title or ""
            hit_snippet = hit.snippet or ""
            entry = by_key.get(key)
            if entry is None:
                entry = MergedHit(title=hit_title, url=hit.url, snippet=hit_snippet,
                                  published=hit.published, image_url=hit.image_url,
                                  thumb_url=hit.thumb_url, width=hit.width,
                                  height=hit.height, source_name=hit.source_name,
                                  duration=hit.duration, channel=hit.channel,
                                  views=hit.views)
                by_key[key] = entry
                seen_identities[key] = {identity}
                if hit.thumb_url:
                    thumb_best[key] = _thumb_key(hit.thumb_url, key, res.name)
            else:
                seen_identities[key].add(identity)
                if hit.url and (not entry.url or _url_key(hit.url) < _url_key(entry.url)):
                    entry.url = hit.url
                if hit.image_url and (not entry.image_url or _url_key(hit.image_url) < _url_key(entry.image_url)):
                    entry.image_url = hit.image_url
                if hit.thumb_url:
                    cand_thumb = _thumb_key(hit.thumb_url, key, res.name)
                    if key not in thumb_best or cand_thumb < thumb_best[key]:
                        thumb_best[key] = cand_thumb
                        entry.thumb_url = hit.thumb_url
                if _dims_key(hit.width, hit.height) > _dims_key(entry.width, entry.height):
                    entry.width, entry.height = hit.width, hit.height
                if _title_key(hit_title) < _title_key(entry.title):
                    entry.title = hit_title
                if _snippet_key(hit_snippet) < _snippet_key(entry.snippet):
                    entry.snippet = hit_snippet
                if hit.published and (not entry.published or _published_key(hit.published) < _published_key(entry.published)):
                    entry.published = hit.published
                if hit.source_name and (not entry.source_name or _text_field_key(hit.source_name) < _text_field_key(entry.source_name)):
                    entry.source_name = hit.source_name
                if hit.duration and (not entry.duration or _text_field_key(hit.duration) < _text_field_key(entry.duration)):
                    entry.duration = hit.duration
                if hit.channel and (not entry.channel or _text_field_key(hit.channel) < _text_field_key(entry.channel)):
                    entry.channel = hit.channel
                if hit.views is not None and (entry.views is None or hit.views > entry.views):
                    entry.views = hit.views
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

    for key, entry in by_key.items():
        primary = entry.image_url or entry.url
        entry.duplicates = sorted(ident for ident in seen_identities[key] if ident != primary)

    return [
        entry
        for _, entry in sorted(
            by_key.items(),
            key=lambda item: (-item[1].score, item[1].best_rank, item[0]),
        )
    ]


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
