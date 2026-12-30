"""Shared SQLite connection setup and file permission hardening.

All storage modules write to the same SQLite database (`TRIVET_DB`). Keeping path
resolution, WAL setup, busy_timeout, and owner-only permissions in one zero-dependency
leaf module avoids drift across modules without coupling their schemas.
"""
from __future__ import annotations

import os
import sqlite3

DEFAULT_DB_PATH = "~/.cache/trivet/cache.db"


def resolve_db_path() -> str:
    """Resolve the configured SQLite database path from TRIVET_DB."""
    return os.path.expanduser(os.environ.get("TRIVET_DB", DEFAULT_DB_PATH))


def harden_db(path: str) -> None:
    """The database holds query history and key ciphertext; keep it owner-only."""
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(path + suffix, 0o600)
        except OSError:
            pass


def connect(path: str, *, busy_timeout_ms: int = 3000, timeout: float = 5.0) -> sqlite3.Connection:
    """Ensure parent directory exists, open SQLite with WAL, and harden permissions."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=timeout)
    harden_db(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
    return conn
