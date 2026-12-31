"""SQLite query cache.

Every search bills each engine, so the same query asked twice (page refresh, back
button, a retyped query) should cost nothing the second time. The row stores the
*merged* result list, which is what the page renders, plus the per-engine status
that the UI reports.

Only successful searches are stored: caching a run where an engine 401'd would
pin that failure in place for the whole TTL and hide a recovered key.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from typing import Any

import db

CACHE_PATH = db.db_path()
CACHE_DIR = os.path.dirname(CACHE_PATH)
TTL_SECONDS = int(os.environ.get("TRIVET_CACHE_TTL", "900"))        # 15 min
NEWS_TTL_SECONDS = int(os.environ.get("TRIVET_NEWS_CACHE_TTL", "300"))  # 5 min
MAX_ROWS = 1000
_PUT_COUNT = 0


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS queries (
            key        TEXT PRIMARY KEY,
            query      TEXT NOT NULL,
            payload    TEXT NOT NULL,
            created_at REAL NOT NULL
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_created ON queries(created_at)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_queries_query_created "
        "ON queries(query COLLATE NOCASE, created_at DESC)"
    )


def _connect():
    return db.open_db("queries", _init_schema, busy_ms=3000)


def normalize_query(query: str) -> str:
    """Fold case and whitespace while preserving quotes, leading dots (.env), and colons (::1)."""
    return " ".join(query.lower().split()).rstrip(" ?!.,;")


def make_key(query: str, engines: list[str], time_range: str, safesearch: str,
             depth: int, deep_policy: str = "auto", mode: str = "web",
             capsule_sig: str = "") -> str:
    # deep_policy, mode, and capsule_sig change what actually ran upstream, so all
    # belong in the key: otherwise switching tabs, policies, or capsules replays
    # the wrong candidate pool.
    raw = json.dumps([normalize_query(query), sorted(engines), time_range, safesearch,
                      depth, deep_policy, mode, capsule_sig])
    return hashlib.sha256(raw.encode()).hexdigest()


def get(key: str, ttl: int | None = None) -> dict[str, Any] | None:
    """Return the cached payload plus its age, or None on miss/expiry."""
    max_age = TTL_SECONDS if ttl is None else ttl
    try:
        with _connect() as conn:
            row = conn.execute(
                "SELECT payload, created_at FROM queries WHERE key = ?", (key,)).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    payload, created = row[0], row[1]
    age = time.time() - created
    if age > max_age:
        return None
    try:
        data = json.loads(payload)
    except ValueError:
        return None
    data["age_s"] = age
    return data


def put(key: str, query: str, payload: dict[str, Any]) -> None:
    global _PUT_COUNT
    now = time.time()
    _PUT_COUNT += 1
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO queries (key, query, payload, created_at) "
                "VALUES (?, ?, ?, ?)",
                (key, query, json.dumps(payload), now))
            if _PUT_COUNT % 25 == 0:
                conn.execute("DELETE FROM queries WHERE created_at < ?", (now - 7 * 86400,))
                conn.execute(
                    "DELETE FROM queries WHERE key NOT IN "
                    "(SELECT key FROM queries ORDER BY created_at DESC LIMIT ?)", (MAX_ROWS,))
    except sqlite3.Error:
        pass  # a dead cache must never fail the search


def recent_prefixes(prefix: str, limit: int = 5) -> list[str]:
    """Return distinct recent cached queries starting with prefix (zero API cost)."""
    norm = normalize_query(prefix)
    if len(norm) < 2:
        return []
    upper = norm + "\U0010ffff"
    try:
        with _connect() as conn:
            rows = conn.execute(
                "SELECT query, MAX(created_at) AS ts FROM queries "
                "WHERE query COLLATE NOCASE > ? AND query COLLATE NOCASE <= ? "
                "GROUP BY query COLLATE NOCASE ORDER BY ts DESC LIMIT ?",
                (norm, upper, max(1, min(10, limit))),
            ).fetchall()
    except sqlite3.Error:
        return []
    return [r[0] for r in rows if isinstance(r[0], str) and r[0]]


def stats() -> dict[str, Any]:
    try:
        with _connect() as conn:
            rows, newest = conn.execute(
                "SELECT COUNT(*), MAX(created_at) FROM queries").fetchone()
    except sqlite3.Error:
        return {"entries": 0}
    return {"entries": rows, "ttl_s": TTL_SECONDS,
            "newest_age_s": round(time.time() - newest) if newest else None}
