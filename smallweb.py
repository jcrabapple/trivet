"""Kagi Small Web as a positive domain prior.

Our ranker already punishes SEO and rewards established publishers, but it had no
concept of "independent human site worth surfacing" — the half of Kagi's stated
policy ("promote content from independent, ad-free sources and personal websites")
that we were missing.

Kagi publishes the list under MIT at kagisearch/smallweb: ~43k personal-blog
domains, updated continuously, with an OPML file and an Atom feed. It is a curated
allowlist, so membership is a weak positive signal, not a guarantee: +0.15 on the
domain prior and a mid trust tier for the SEO classifier.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

from dataset import RemoteDataset

URL = "https://raw.githubusercontent.com/kagisearch/smallweb/main/smallweb.txt"
PATH = os.path.expanduser("~/.cache/trivet/smallweb.txt")
MAX_AGE_DAYS = 7

# Shared RSS feed-proxy / multi-tenant feed hosts that appear in smallweb.txt
# because individual blogs syndicate through them; never treat the proxy root as indie.
_SHARED_FEED_HOSTS = frozenset({
    "feeds.feedburner.com", "feeds2.feedburner.com", "feedburner.com",
    "blogger.com", "feedpress.me", "api.paragraph.com",
    "world.hey.com", "listed.to", "substack.com", "medium.com",
})
_FEED_SUB_RE = re.compile(r"^(?:feeds?|rss)\.")


def _parse(path: str) -> frozenset[str]:
    domains: set[str] = set()
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                host = (urlsplit(line.split()[0]).hostname or "").lower().rstrip(".")
            except ValueError:
                continue
            if host.startswith("www."):
                host = host[4:]
            if not host or host in _SHARED_FEED_HOSTS:
                continue
            domains.add(host)
            if _FEED_SUB_RE.match(host):
                base = _FEED_SUB_RE.sub("", host, count=1)
                if "." in base and base not in _SHARED_FEED_HOSTS:
                    domains.add(base)
    return frozenset(domains)


_dataset: RemoteDataset[frozenset[str]] = RemoteDataset(
    lambda: URL, lambda: PATH, MAX_AGE_DAYS, _parse, frozenset()
)
refresh = _dataset.refresh
_load = _dataset.load
ensure = _dataset.ensure
size = _dataset.size


def is_small(host: str) -> bool:
    """Membership test. Exact host only: subdomains are separate sites."""
    domains = _load()
    if not domains or not host:
        return False
    h = host.strip().lower().split("@")[-1].split(":")[0].rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    return h in domains
