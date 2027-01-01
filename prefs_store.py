"""Server-side synced preferences stored in SQLite (with cookie fallback).

Saving Preferences writes both browser cookies and this table so signing in on a
new device (e.g. phone vs desktop) immediately inherits your engines, theme,
safe search, quick answer, and affinity settings.
"""
from __future__ import annotations

import sqlite3
import time

import db

ALLOWED_KEYS = frozenset({
    "engines", "theme", "ss", "per", "newtab", "suggest", "suggest_engine",
    "answer", "answer_engine", "answer_auto", "deep", "affinity",
})
MAX_VALUE_LEN = 256


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_prefs (
            user       TEXT NOT NULL,
            key        TEXT NOT NULL,
            value      TEXT NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY (user, key)
        )""")


def load_with_timestamp(user: str = "default") -> tuple[dict[str, str], float | None]:
    u = (user or "default").strip() or "default"
    try:
        with db.open_db("user_prefs", _init_schema) as conn:
            rows = conn.execute(
                "SELECT key, value, updated_at FROM user_prefs WHERE user = ?", (u,)
            ).fetchall()
    except sqlite3.Error:
        return {}, None
    prefs: dict[str, str] = {}
    latest_ts: float | None = None
    for k, v, updated_at in rows:
        if k not in ALLOWED_KEYS:
            continue
        prefs[k] = v
        try:
            ts = float(updated_at)
        except (TypeError, ValueError):
            continue
        if latest_ts is None or ts > latest_ts:
            latest_ts = ts
    return prefs, latest_ts


def load(user: str = "default") -> dict[str, str]:
    return load_with_timestamp(user)[0]


def save(values: dict[str, str], user: str = "default") -> float | None:
    u = (user or "default").strip() or "default"
    now = time.time()
    rows = [(u, k, str(v)[:MAX_VALUE_LEN], now) for k, v in values.items() if k in ALLOWED_KEYS]
    if not rows:
        return None
    try:
        with db.open_db("user_prefs", _init_schema) as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO user_prefs (user, key, value, updated_at) "
                "VALUES (?, ?, ?, ?)",
                rows,
            )
    except sqlite3.Error:
        return None
    return now
