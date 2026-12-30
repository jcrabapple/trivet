"""Personal domain controls: block, lower, raise, or pin domains in SQLite.

Rules apply during ranking (after cache lookup), so changing a domain's action
takes effect immediately without re-billing any search engine.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any
from urllib.parse import urlsplit

import db

VALID_ACTIONS = ("block", "lower", "raise", "pin")
ACTION_LABELS = {
    "block": "Blocked",
    "lower": "Lowered",
    "raise": "Raised",
    "pin": "Pinned",
}
MAX_IMPORT = 2000
MAX_SCAN_LINES = 25000
_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_UBLACKLIST_PREFIX = re.compile(r"^(?:\*|https?)://", re.I)
# Multi-tenant / public-suffix roots that must not be escalated to whole-root blocks
# when a wildcard pattern like `*://*.github.io/spam/*` is imported.
_WILDCARD_FORBIDDEN_ROOTS = frozenset({
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
    "substack.com", "blogspot.com", "wordpress.com", "medium.com",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "co.nz",
})


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS domain_rules (
            domain     TEXT PRIMARY KEY,
            action     TEXT NOT NULL,
            note       TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL
        )""")


def _conn():
    return db.open_db("domain_rules", _init_schema)


def normalize_domain(raw: str, *, allow_paths: bool = True) -> str:
    """Extract and validate a lowercase domain from a host, URL, or uBlacklist rule."""
    text = (raw or "").strip().lower()
    if not text or len(text) > 512:
        return ""
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text):
        return ""
    # Skip regex rules, exceptions, and comment lines from uBlacklist files.
    if text.startswith(("/", "@", "#", "!")):
        return ""
    had_wildcard = False
    # Handle uBlacklist match patterns such as *://*.example.com/*
    text = _UBLACKLIST_PREFIX.sub("https://", text)
    if "://" in text:
        try:
            parts = urlsplit(text)
            _ = parts.port
        except ValueError:
            return ""
        if parts.scheme not in ("http", "https"):
            return ""
        if parts.username or parts.password or "@" in (parts.netloc or ""):
            return ""
        if not allow_paths and parts.path not in ("", "/", "/*"):
            return ""
        host = (parts.netloc or "").split(":")[0]
    else:
        if "@" in text.split("/")[0].split("?")[0].split("#")[0]:
            return ""
        if not allow_paths and "/" in text:
            _, _, rest = text.partition("/")
            if rest not in ("", "*"):
                return ""
        host_port = text.split("/")[0].split("?")[0].split("#")[0]
        if ":" in host_port:
            try:
                _ = urlsplit(f"https://{host_port}").port
            except ValueError:
                return ""
            host = host_port.split(":")[0]
        else:
            host = host_port

    host = host.strip().rstrip(".")
    while host.startswith("*."):
        had_wildcard = True
        host = host[2:]
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return ""
    labels = host.split(".")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        return ""
    if not allow_paths and had_wildcard and host in _WILDCARD_FORBIDDEN_ROOTS:
        return ""
    return host


def match_rule(host: str, rules: dict[str, str]) -> tuple[str, str] | None:
    """Return (matched_domain, action) for host or its nearest parent domain."""
    if not host or not rules:
        return None
    h = host.strip().lower().split("@")[-1].split(":")[0].rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    parts = h.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        action = rules.get(cand)
        if action:
            return cand, action
    return None


def rules_map() -> dict[str, str]:
    """Return {domain: action} for all saved domain rules."""
    try:
        with _conn() as conn:
            rows = conn.execute("SELECT domain, action FROM domain_rules").fetchall()
    except sqlite3.Error:
        return {}
    return {d: a for d, a in rows if a in VALID_ACTIONS}


def list_rules() -> list[dict[str, Any]]:
    """Return all saved rules ordered by action group then domain."""
    order = {"block": 0, "lower": 1, "raise": 2, "pin": 3}
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT domain, action, note, updated_at FROM domain_rules"
            ).fetchall()
    except sqlite3.Error:
        return []
    out = [
        {"domain": d, "action": a, "note": n, "updated_at": ts}
        for d, a, n, ts in rows
        if a in VALID_ACTIONS
    ]
    out.sort(key=lambda r: (order.get(r["action"], 9), r["domain"]))
    return out


def set_rule(raw_domain: str, action: str, note: str = "") -> str:
    """Save or clear a domain rule. Returns the normalized domain."""
    domain = normalize_domain(raw_domain)
    if not domain:
        raise ValueError("Enter a valid domain name (for example, example.com).")
    act = (action or "").strip().lower()
    if act in ("", "normal", "clear", "reset", "delete", "remove"):
        delete_rule(domain)
        return domain
    if act not in VALID_ACTIONS:
        raise ValueError(f"Unknown domain action: {action!r}")
    clean_note = " ".join((note or "").split())[:160]
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO domain_rules (domain, action, note, updated_at) "
            "VALUES (?, ?, ?, ?)",
            (domain, act, clean_note, time.time()),
        )
    return domain


def delete_rule(raw_domain: str) -> bool:
    domain = normalize_domain(raw_domain)
    if not domain:
        return False
    with _conn() as conn:
        cur = conn.execute("DELETE FROM domain_rules WHERE domain = ?", (domain,))
        return cur.rowcount > 0


def count() -> int:
    try:
        with _conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM domain_rules").fetchone()
            return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0


def export_json() -> str:
    payload = {
        "version": 1,
        "rules": [
            {"domain": r["domain"], "action": r["action"], "note": r["note"]}
            for r in list_rules()
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def export_ublacklist() -> str:
    lines = [
        f"*://*.{r['domain']}/*"
        for r in list_rules()
        if r["action"] == "block"
    ]
    return ("\n".join(lines) + "\n") if lines else ""


def import_text(raw: str, default_action: str = "block") -> tuple[int, int]:
    """Import Trivet JSON or plain-text / uBlacklist lines.

    Returns (imported_count, skipped_count).
    """
    act_default = default_action if default_action in VALID_ACTIONS else "block"
    text = (raw or "").strip()
    if not text:
        return 0, 0

    pairs: list[tuple[str, str, str]] = []
    skipped = 0

    if text.startswith(("{", "[")):
        try:
            data = json.loads(text)
        except ValueError:
            raise ValueError("Invalid JSON payload.")
        if isinstance(data, list):
            for item in data[:MAX_IMPORT]:
                if isinstance(item, str):
                    d = normalize_domain(item)
                    if d:
                        pairs.append((d, act_default, ""))
                    else:
                        skipped += 1
                elif isinstance(item, dict):
                    d = normalize_domain(str(item.get("domain", "")))
                    a = str(item.get("action", act_default)).lower()
                    n = str(item.get("note", ""))[:160]
                    if d and a in VALID_ACTIONS:
                        pairs.append((d, a, n))
                    else:
                        skipped += 1
                else:
                    skipped += 1
        elif isinstance(data, dict):
            if isinstance(data.get("rules"), list):
                for item in data["rules"][:MAX_IMPORT]:
                    if not isinstance(item, dict):
                        skipped += 1
                        continue
                    d = normalize_domain(str(item.get("domain", "")))
                    a = str(item.get("action", act_default)).lower()
                    n = str(item.get("note", ""))[:160]
                    if d and a in VALID_ACTIONS:
                        pairs.append((d, a, n))
                    else:
                        skipped += 1
            else:
                for key in VALID_ACTIONS:
                    vals = data.get(key)
                    if isinstance(vals, list):
                        for item in vals[:MAX_IMPORT]:
                            d = normalize_domain(str(item))
                            if d:
                                pairs.append((d, key, ""))
                            else:
                                skipped += 1
        else:
            raise ValueError("Unsupported JSON structure.")
    else:
        for line_no, line in enumerate(text.splitlines()):
            if len(pairs) >= MAX_IMPORT or line_no >= MAX_SCAN_LINES:
                break
            line = line.strip()
            if not line or line.startswith(("#", "//", "!")):
                continue
            if line.startswith("@"):
                skipped += 1
                continue
            # Drop trailing comments separated by whitespace
            if " #" in line:
                line = line.split(" #", 1)[0].strip()
            d = normalize_domain(line, allow_paths=False)
            if d:
                pairs.append((d, act_default, ""))
            else:
                skipped += 1

    if not pairs:
        return 0, skipped

    now = time.time()
    deduped: dict[str, tuple[str, str]] = {}
    for d, a, n in pairs[:MAX_IMPORT]:
        deduped[d] = (a, " ".join(n.split())[:160])

    with _conn() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO domain_rules (domain, action, note, updated_at) "
            "VALUES (?, ?, ?, ?)",
            [(d, a, n, now) for d, (a, n) in deduped.items()],
        )
    return len(deduped), skipped
