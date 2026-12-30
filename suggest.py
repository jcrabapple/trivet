"""Live query completions from Google (Serper), Brave, and local query history.

The browser only talks to Trivet's same-origin routes. Vendor credentials stay on
the server, successful responses share a bounded five-minute in-memory cache, and
failures are never cached as empty suggestions.
"""
from __future__ import annotations

import time
from collections import OrderedDict

import httpx

import cache

ENDPOINT = "https://google.serper.dev/autocomplete"
BRAVE_ENDPOINT = "https://api.search.brave.com/res/v1/suggest/search"
DDG_ENDPOINT = "https://duckduckgo.com/ac/"
TTL_SECONDS = 300.0
MAX_ENTRIES = 256
MAX_SUGGESTIONS = 8
_CACHE: OrderedDict[tuple[str, str, int], tuple[float, tuple[str, ...]]] = OrderedDict()


def normalize(query: str) -> str:
    """Collapse whitespace and bound input before it reaches the paid upstream."""
    return " ".join(query.split())[:200].strip()


def _cached(key: tuple[str, str, int], now: float) -> tuple[str, ...] | None:
    row = _CACHE.get(key)
    if row is None:
        return None
    expires, values = row
    if expires <= now:
        _CACHE.pop(key, None)
        return None
    _CACHE.move_to_end(key)
    return values


def _store(key: tuple[str, str, int], values: list[str], now: float) -> list[str]:
    result = tuple(values)
    _CACHE[key] = (now + TTL_SECONDS, result)
    _CACHE.move_to_end(key)
    while len(_CACHE) > MAX_ENTRIES:
        _CACHE.popitem(last=False)
    return list(result)


def clear_cache() -> None:
    _CACHE.clear()


def _dedupe(items: list[str], query: str, limit: int) -> list[str]:
    values: list[str] = []
    seen = {query.casefold()}
    for raw in items:
        value = normalize(raw)
        folded = value.casefold()
        if not value or folded in seen:
            continue
        seen.add(folded)
        values.append(value)
        if len(values) >= limit:
            break
    return values


async def get(client: httpx.AsyncClient, query: str, api_key: str,
              limit: int = MAX_SUGGESTIONS) -> list[str]:
    """Return clean, deduplicated Serper suggestions; raise on upstream failure."""
    query = normalize(query)
    limit = max(1, min(MAX_SUGGESTIONS, limit))
    if not query or not api_key:
        return []
    key = ("serper", query.casefold(), limit)
    now = time.monotonic()
    cached = _cached(key, now)
    if cached is not None:
        return list(cached)

    response = await client.post(
        ENDPOINT,
        headers={"X-API-KEY": api_key, "Accept": "application/json"},
        json={"q": query, "gl": "us", "hl": "en"},
        timeout=1.5,
    )
    response.raise_for_status()
    payload = response.json()
    raw = payload.get("suggestions", [])
    if not isinstance(raw, list):
        raise ValueError("Serper autocomplete returned an invalid suggestions field")

    raw_vals = [
        item["value"] for item in raw
        if isinstance(item, dict) and isinstance(item.get("value"), str)
    ]
    return _store(key, _dedupe(raw_vals, query, limit), now)


async def get_brave(client: httpx.AsyncClient, query: str, api_key: str,
                    limit: int = MAX_SUGGESTIONS) -> list[str]:
    """Return clean, deduplicated Brave autosuggest completions; raise on failure."""
    query = normalize(query)
    limit = max(1, min(MAX_SUGGESTIONS, limit))
    if not query or not api_key:
        return []
    key = ("brave", query.casefold(), limit)
    now = time.monotonic()
    cached = _cached(key, now)
    if cached is not None:
        return list(cached)

    response = await client.get(
        BRAVE_ENDPOINT,
        headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
        params={"q": query, "count": limit},
        timeout=1.5,
    )
    response.raise_for_status()
    payload = response.json()
    raw = payload.get("results", [])
    if not isinstance(raw, list):
        raise ValueError("Brave autosuggest returned an invalid results field")

    raw_vals = [
        item["query"] for item in raw
        if isinstance(item, dict) and isinstance(item.get("query"), str)
    ]
    return _store(key, _dedupe(raw_vals, query, limit), now)


async def get_ddg(client: httpx.AsyncClient, query: str,
                  limit: int = MAX_SUGGESTIONS) -> list[str]:
    """Return clean, deduplicated DuckDuckGo autocomplete suggestions (no key)."""
    query = normalize(query)
    limit = max(1, min(MAX_SUGGESTIONS, limit))
    if not query:
        return []
    key = ("ddg", query.casefold(), limit)
    now = time.monotonic()
    cached = _cached(key, now)
    if cached is not None:
        return list(cached)

    response = await client.get(
        DDG_ENDPOINT,
        params={"q": query, "type": "list"},
        headers={"Accept": "application/json"},
        timeout=1.5,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, list) or len(payload) < 2 or not isinstance(payload[1], list):
        raise ValueError("DuckDuckGo autocomplete returned an unexpected payload")

    raw_vals = [item for item in payload[1] if isinstance(item, str)]
    return _store(key, _dedupe(raw_vals, query, limit), now)


def local_history(query: str, limit: int = MAX_SUGGESTIONS) -> list[str]:
    """Zero-cost local prefix completions from Trivet's own SQLite query cache."""
    query = normalize(query)
    if len(query) < 2:
        return []
    return _dedupe(cache.recent_prefixes(query, limit=limit), query, limit)


def merge_suggestions(primary: list[str], extra: list[str], query: str,
                      limit: int = MAX_SUGGESTIONS) -> list[str]:
    """Combine primary and fallback/local suggestions without duplicates."""
    return _dedupe(list(primary) + list(extra), normalize(query), limit)
