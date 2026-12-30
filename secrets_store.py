"""Encrypted storage for search-engine API keys entered through the web UI.

Keys are write-only from the interface's point of view: the page shows the last four
characters and nothing else. The ciphertext lives beside the query cache, encrypted
with AES-256-GCM under a key derived from the operator's session secret, so a copy of
the database without that secret is not a copy of the credentials.

If no secret is configured, storing refuses rather than falling back to plaintext.
"""
from __future__ import annotations

import os
import sqlite3
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import db

SALT = b"trivet-api-keys-v1"


class NoSecret(RuntimeError):
    """Raised when no secret is configured, so nothing can be encrypted safely."""


def _secret() -> str:
    """Key-encryption secret.

    `TRIVET_SECRET_KEY` is the intended one. `TRIVET_SESSION_SECRET` is still
    accepted so an installation that stored keys before the split keeps working,
    but rotating a *session* secret should not destroy credentials, so anything
    written now uses the dedicated key and `migrate()` re-encrypts old rows.
    """
    for name in ("TRIVET_SECRET_KEY", "TRIVET_SESSION_SECRET"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    raise NoSecret("Set TRIVET_SECRET_KEY (or TRIVET_SESSION_SECRET) to store API keys.")


def _aead_for(secret: str) -> AESGCM:
    raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=b"").derive(
        secret.encode())
    return AESGCM(raw)


def _aead() -> AESGCM:
    return _aead_for(_secret())


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            name       TEXT PRIMARY KEY,
            nonce      BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            last4      TEXT NOT NULL,
            updated_at REAL NOT NULL
        )""")


def _conn():
    return db.open_db("api_keys", _init_schema)


def _candidate_secrets() -> list[str]:
    candidates: list[str] = []
    for name_ in ("TRIVET_SECRET_KEY", "TRIVET_SESSION_SECRET"):
        value = os.environ.get(name_, "").strip()
        if value and value not in candidates:
            candidates.append(value)
    return candidates


def save(name: str, value: str) -> None:
    value = (value or "").strip()
    if len(value) < 8:
        raise ValueError("Key looks too short to be real. Paste the full API key from your provider and click Save.")
    nonce = os.urandom(12)
    ct = _aead().encrypt(nonce, value.encode(), name.encode())
    with _conn() as conn:
        conn.execute(
            "INSERT INTO api_keys (name, nonce, ciphertext, last4, updated_at) "
            "VALUES (?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
            "nonce=excluded.nonce, ciphertext=excluded.ciphertext, "
            "last4=excluded.last4, updated_at=excluded.updated_at",
            (name, nonce, ct, value[-4:], time.time()))


def delete(name: str) -> None:
    with _conn() as conn:
        conn.execute("DELETE FROM api_keys WHERE name = ?", (name,))


def load() -> dict[str, str]:
    """Decrypt every stored key. Unreadable rows are skipped, not fatal."""
    out: dict[str, str] = {}
    try:
        with _conn() as conn:
            rows = conn.execute("SELECT name, nonce, ciphertext FROM api_keys").fetchall()
    except sqlite3.Error:
        return out
    candidates = _candidate_secrets()
    for name, nonce, ct in rows:
        for secret in candidates:
            try:
                out[name] = _aead_for(secret).decrypt(nonce, ct, name.encode()).decode()
                break
            except Exception:  # noqa: BLE001 - wrong key is expected while migrating
                continue
    return out


def migrate() -> int:
    """Re-encrypt rows still readable only by the legacy key. Returns the count."""
    primary = os.environ.get("TRIVET_SECRET_KEY", "").strip()
    legacy = os.environ.get("TRIVET_SESSION_SECRET", "").strip()
    if not primary or not legacy or primary == legacy:
        return 0
    try:
        with _conn() as conn:
            rows = conn.execute("SELECT name, nonce, ciphertext FROM api_keys").fetchall()
    except sqlite3.Error:
        return 0
    moved = 0
    for name, nonce, ct in rows:
        try:
            _aead_for(primary).decrypt(nonce, ct, name.encode())
            continue                       # already under the primary key
        except Exception:  # noqa: BLE001
            pass
        try:
            value = _aead_for(legacy).decrypt(nonce, ct, name.encode()).decode()
        except Exception:  # noqa: BLE001
            continue
        save(name, value)
        moved += 1
    return moved


def status() -> dict[str, dict]:
    """What the UI may show: last four characters, age, and whether decryptable."""
    out: dict[str, dict] = {}
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT name, nonce, ciphertext, last4, updated_at FROM api_keys").fetchall()
    except sqlite3.Error:
        return out
    aeads = [_aead_for(s) for s in _candidate_secrets()]
    for name, nonce, ct, last4, updated in rows:
        readable = False
        for aead in aeads:
            try:
                aead.decrypt(nonce, ct, name.encode())
                readable = True
                break
            except Exception:  # noqa: BLE001
                continue
        out[name] = {"last4": last4, "updated_at": updated, "readable": readable}
    return out


def available() -> bool:
    """True when a secret exists, i.e. when the UI may accept keys."""
    try:
        _secret()
        return True
    except NoSecret:
        return False
