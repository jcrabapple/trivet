"""Shared host and URL hostname normalization helpers.

Kept dependency-free (stdlib only) so pure modules like merge.py and
smallweb.py never acquire transitive dependencies on db.py or SQLite.
"""
from __future__ import annotations

from urllib.parse import urlsplit


def strip_www(host: str, *, preserve_two_label: bool = False) -> str:
    """Strip a leading 'www.' prefix from a normalized host string.

    When preserve_two_label is True, two-label hosts such as 'www.com' are
    left intact so callers like domains.normalize_domain do not collapse them
    to a bare TLD.
    """
    if preserve_two_label and host.count(".") < 2:
        return host
    return host.removeprefix("www.")


def normalize_host(host: str, *, strip_port: bool = True) -> str:
    """Normalize a host string: trim, lowercase, drop userinfo/port/dots/www."""
    h = str(host or "").strip().lower()
    if "@" in h:
        h = h.rsplit("@", 1)[-1]
    if strip_port:
        if h.startswith("[") and "]" in h:
            h = h[1:h.index("]")]
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
    h = h.rstrip(".")
    return strip_www(h)


def host_of(url: str) -> str:
    """Extract and normalize the hostname from a URL, returning '' on error."""
    try:
        host = urlsplit((url or "").strip()).hostname or ""
    except ValueError:
        return ""
    return strip_www(host.lower().rstrip("."))


def clean_host(host: str, url: str = "") -> str:
    """Normalize a host string, falling back to host_of(url) when host is empty."""
    h = normalize_host(host)
    if not h and url:
        return host_of(url)
    return h
