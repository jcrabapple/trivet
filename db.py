"""Shared hardened SQLite connection helper for Trivet.

Centralizes dynamic TRIVET_DB resolution, owner-only (0600) file creation and
WAL hardening, one-time per-file schema initialization, transaction commit/
rollback, and guaranteed connection closing.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
from typing import Callable, Iterator

_INIT_LOCK = threading.Lock()
_INITIALIZED: set[tuple[str, int, str]] = set()


def db_path() -> str:
    return os.path.expanduser(os.environ.get("TRIVET_DB", "~/.cache/trivet/cache.db"))


def harden(path: str) -> None:
    """Keep the SQLite DB and its WAL/SHM sidecars owner-only (0600)."""
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(path + suffix, 0o600)
        except OSError:
            pass


def _file_inode(path: str) -> int:
    try:
        return os.stat(path).st_ino
    except OSError:
        return 0


def reset_init_cache() -> None:
    with _INIT_LOCK:
        _INITIALIZED.clear()


@contextlib.contextmanager
def open_db(
    init_key: str = "",
    init_fn: Callable[[sqlite3.Connection], None] | None = None,
    *,
    timeout: float = 5.0,
    busy_ms: int = 2000,
) -> Iterator[sqlite3.Connection]:
    """Open TRIVET_DB in a transaction and guarantee `conn.close()` on exit."""
    path = db_path()
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    if not os.path.exists(abs_path):
        try:
            fd = os.open(abs_path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
        except OSError:
            pass

    conn = sqlite3.connect(abs_path, timeout=timeout)
    try:
        conn.execute(f"PRAGMA busy_timeout={int(busy_ms)}")
        ino = _file_inode(abs_path)
        wal_key = (abs_path, ino, "__wal__")
        schema_key = (abs_path, ino, init_key) if (init_key and init_fn is not None) else None

        need_wal = wal_key not in _INITIALIZED
        need_schema = schema_key is not None and schema_key not in _INITIALIZED
        if need_wal or need_schema:
            with _INIT_LOCK:
                if wal_key not in _INITIALIZED:
                    conn.execute("PRAGMA journal_mode=WAL")
                    harden(abs_path)
                    _INITIALIZED.add(wal_key)
                if schema_key is not None and schema_key not in _INITIALIZED and init_fn is not None:
                    init_fn(conn)
                    conn.commit()
                    harden(abs_path)
                    _INITIALIZED.add(schema_key)

        try:
            yield conn
            conn.commit()
        except BaseException:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()
