"""Bangs: `!gh rust ownership` jumps straight to GitHub's own search.

Built-in definitions come from kagisearch/bangs (MIT), the same list Kagi uses, so
familiar triggers work out of the box. Custom user bangs live in SQLite and always
take precedence over the built-in list. Both leading (`!w fedora`) and trailing
(`fedora !w`) placement are accepted.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.request
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

import db

URL = "https://raw.githubusercontent.com/kagisearch/bangs/main/data/bangs.json"
PATH = os.path.expanduser("~/.cache/trivet/bangs.json")
MAX_AGE_DAYS = 30          # triggers change slowly
MAX_DATASET_BYTES = 16 * 1024 * 1024

_TRIGGER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,30}$")
_POPULAR_TRIGGERS = (
    "w", "gh", "yt", "r", "so", "mdn", "hn", "arch", "pypi", "npm",
    "crates", "maps", "g", "ddg", "k", "imdb", "amz", "dict",
)
_POPULAR_RANK = {t: i for i, t in enumerate(_POPULAR_TRIGGERS)}

_state: dict[str, object] = {"mtime": 0.0, "map": {}, "primary": []}


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS custom_bangs (
            trigger    TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            template   TEXT NOT NULL,
            updated_at REAL NOT NULL
        )""")


def _conn():
    return db.open_db("custom_bangs", _init_schema)


def refresh(timeout: int = 30) -> int:
    parent = os.path.dirname(os.path.abspath(PATH))
    os.makedirs(parent, exist_ok=True)
    tmp_path = ""
    try:
        with urllib.request.urlopen(URL, timeout=timeout) as resp:
            data = resp.read(MAX_DATASET_BYTES + 1)
        if len(data) > MAX_DATASET_BYTES:
            return 0
        with tempfile.NamedTemporaryFile(dir=parent, delete=False, prefix=".bangs.", suffix=".tmp") as fh:
            fh.write(data)
            tmp_path = fh.name
        os.replace(tmp_path, PATH)
    except Exception:  # noqa: BLE001
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return 0
    _state["mtime"] = 0.0
    return len(_load())


def _load() -> dict[str, dict]:
    try:
        mtime = os.path.getmtime(PATH)
    except OSError:
        return {}
    if _state["mtime"] == mtime and _state["map"]:
        return _state["map"]  # type: ignore[return-value]
    table: dict[str, dict] = {}
    primary: list[tuple[str, str, str]] = []
    try:
        with open(PATH) as fh:
            entries = json.load(fh)
    except (OSError, ValueError):
        return {}
    for entry in entries:
        main_t = (entry.get("t") or "").strip().lower()
        name = str(entry.get("s") or main_t)
        dom = str(entry.get("d") or "")
        if main_t and main_t not in table:
            primary.append((main_t, name, dom))
        triggers = [main_t] + list(entry.get("ts") or [])
        for trig in triggers:
            trig = str(trig).strip().lower()
            if trig and trig not in table:
                table[trig] = entry
    _state["mtime"] = mtime
    _state["map"] = table
    _state["primary"] = primary
    return table


def ensure(max_age_days: int = MAX_AGE_DAYS) -> None:
    try:
        age_days = (time.time() - os.path.getmtime(PATH)) / 86400
    except OSError:
        age_days = 1e9
    if age_days > max_age_days:
        refresh()


# --------------------------------------------------------------- custom bangs
def normalize_trigger(raw: str) -> str:
    t = (raw or "").strip().lstrip("!").strip().lower()
    if not t or not _TRIGGER_RE.match(t):
        return ""
    return t


def list_custom() -> list[dict[str, Any]]:
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT trigger, name, template, updated_at FROM custom_bangs ORDER BY trigger"
            ).fetchall()
    except sqlite3.Error:
        return []
    out: list[dict[str, Any]] = []
    for trig, name, tmpl, ts in rows:
        dom = urlsplit(tmpl).netloc.lower()
        if dom.startswith("www."):
            dom = dom[4:]
        out.append({
            "trigger": trig, "name": name, "template": tmpl,
            "domain": dom, "updated_at": ts,
        })
    return out


def _custom_map() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for item in list_custom():
        out[item["trigger"]] = {
            "t": item["trigger"],
            "s": item["name"],
            "d": item["domain"],
            "u": item["template"],
            "custom": True,
        }
    return out


def save_custom(raw_trigger: str, name: str, template: str) -> dict[str, Any]:
    trig = normalize_trigger(raw_trigger)
    if not trig:
        raise ValueError("Trigger must start with a letter or number (a-z, 0-9, ., -, _).")
    clean_name = " ".join((name or "").split())[:80] or trig
    tmpl = (template or "").strip()
    if any(ch.isspace() or ord(ch) < 0x20 for ch in tmpl):
        raise ValueError("URL template must not contain whitespace or control characters.")
    if len(tmpl) > 1024:
        raise ValueError("URL template is too long.")
    for alt in ("%s", "%S", "{searchTerms}"):
        if alt in tmpl and "{{{s}}}" not in tmpl:
            tmpl = tmpl.replace(alt, "{{{s}}}")
    try:
        probe = urlsplit(tmpl.replace("{{{s}}}", "test"))
    except ValueError:
        raise ValueError("Invalid URL template.")
    if probe.scheme.lower() not in ("http", "https") or not probe.hostname:
        raise ValueError("URL template must start with http:// or https:// and include a host.")
    now = time.time()
    with _conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO custom_bangs (trigger, name, template, updated_at) "
            "VALUES (?, ?, ?, ?)",
            (trig, clean_name, tmpl, now),
        )
    dom = (probe.hostname or "").lower()
    if dom.startswith("www."):
        dom = dom[4:]
    return {"trigger": trig, "name": clean_name, "template": tmpl, "domain": dom, "updated_at": now}


def delete_custom(raw_trigger: str) -> bool:
    trig = normalize_trigger(raw_trigger)
    if not trig:
        return False
    with _conn() as conn:
        cur = conn.execute("DELETE FROM custom_bangs WHERE trigger = ?", (trig,))
        return cur.rowcount > 0


def custom_count() -> int:
    try:
        with _conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM custom_bangs").fetchone()
            return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0


# ------------------------------------------------------- resolution & suggest
# Match bangs ONLY at the start (`!w fedora`) or end (`fedora !w`) of a query so
# mid-query expressions like `if !x in bash` or `why is !true false` are never hijacked.
_LEADING_BANG_RE = re.compile(r"^!([a-z0-9][a-z0-9._-]{0,30})(?:\s+(.*))?$", re.I | re.S)
_TRAILING_BANG_RE = re.compile(r"^(.*?)\s+!([a-z0-9][a-z0-9._-]{0,30})$", re.I | re.S)


def _encode_template(template: str, rest: str) -> str:
    idx = template.find("{{{s}}}")
    q_idx = template.find("?")
    encoded = quote(rest, safe="") if (q_idx == -1 or idx < q_idx) else quote_plus(rest)
    return template.replace("{{{s}}}", encoded)


def resolve(query: str) -> dict | None:
    """Return {url, name, domain, trigger, custom} when the query carries a known bang."""
    q = (query or "").strip()
    if not q or (q.startswith('"') and q.endswith('"') and len(q) >= 2):
        return None
    m = _LEADING_BANG_RE.match(q)
    if m:
        trigger = m.group(1).lower()
        rest = " ".join((m.group(2) or "").split())
    else:
        m = _TRAILING_BANG_RE.match(q)
        if not m:
            return None
        rest = " ".join((m.group(1) or "").split())
        trigger = m.group(2).lower()
    custom = _custom_map()
    entry = custom.get(trigger)
    if entry is None:
        table = _load()
        entry = table.get(trigger) if table else None
    if not entry:
        return None
    template = entry.get("u") or ""
    if "{{{s}}}" in template:
        if rest:
            target = _encode_template(template, rest)
        else:
            # No terms: land on the site origin (preserving custom http://host:port).
            if entry.get("custom"):
                parts = urlsplit(template.replace("{{{s}}}", ""))
                target = f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
            else:
                domain = entry.get("ad") or entry.get("d") or ""
                target = f"https://{domain}" if domain else template.replace("{{{s}}}", "")
    else:
        target = template
    if target.startswith("/search?q="):
        # Built-in Kagi site-scoped bangs (e.g. !cpp, !brew): execute locally in Trivet!
        return {"url": target, "name": entry.get("s") or trigger,
                "domain": entry.get("ad") or entry.get("d") or "trivet",
                "trigger": trigger, "custom": False}
    if not target.lower().startswith(("http://", "https://")):
        return None
    return {"url": target, "name": entry.get("s") or trigger,
            "domain": entry.get("ad") or entry.get("d") or (urlsplit(target).hostname or ""),
            "trigger": trigger, "custom": bool(entry.get("custom"))}


def search(raw_prefix: str, limit: int = 8) -> list[dict[str, Any]]:
    """Zero-cost local prefix autocomplete for `!` bangs (custom bangs first)."""
    limit = max(1, min(16, limit))
    text = (raw_prefix or "").strip()
    if text.startswith("!"):
        text = text[1:]
    # If the user already typed a space after a bang (`!gh rust`), stop suggesting bangs.
    if " " in text:
        return []
    needle = text.lower()

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Custom bangs: exact trigger, then trigger prefix, then name match (2+ chars).
    custom_items = list_custom()
    custom_exact = [c for c in custom_items if needle and c["trigger"] == needle]
    custom_pref = [c for c in custom_items
                   if c["trigger"] != needle and (not needle or c["trigger"].startswith(needle))]
    custom_name = [c for c in custom_items
                   if len(needle) >= 2 and c["trigger"] != needle
                   and not c["trigger"].startswith(needle)
                   and needle in c["name"].lower()]
    for c in custom_exact + custom_pref + custom_name:
        if c["trigger"] in seen:
            continue
        seen.add(c["trigger"])
        results.append({
            "trigger": c["trigger"], "name": c["name"],
            "domain": c["domain"], "custom": True,
        })
        if len(results) >= limit:
            return results

    # 2. Built-in Kagi bangs.
    table = _load()
    if not table:
        return results
    primary: list[tuple[str, str, str]] = _state.get("primary") or []  # type: ignore[assignment]

    if not needle:
        # Bare `!`: show popular staples.
        for trig in _POPULAR_TRIGGERS:
            if trig in seen or trig not in table:
                continue
            entry = table[trig]
            seen.add(trig)
            results.append({
                "trigger": trig, "name": str(entry.get("s") or trig),
                "domain": str(entry.get("d") or ""), "custom": False,
            })
            if len(results) >= limit:
                return results
        return results

    # Exact match in built-in table (even if alias).
    if needle in table and needle not in seen:
        entry = table[needle]
        seen.add(needle)
        results.append({
            "trigger": needle, "name": str(entry.get("s") or needle),
            "domain": str(entry.get("d") or ""), "custom": False,
        })
        if len(results) >= limit:
            return results

    # Trigger prefix matches (popular staples first, then shortest triggers).
    pref_matches = [
        (trig, name, dom) for trig, name, dom in primary
        if trig.startswith(needle) and trig not in seen
    ]
    pref_matches.sort(key=lambda r: (_POPULAR_RANK.get(r[0], 9999), len(r[0]), r[0]))
    for trig, name, dom in pref_matches:
        seen.add(trig)
        results.append({"trigger": trig, "name": name, "domain": dom, "custom": False})
        if len(results) >= limit:
            return results

    # Name prefix fallback (e.g. `!wiki` -> Wikipedia `!w`).
    if len(needle) >= 2 and len(results) < limit:
        name_matches = [
            (trig, name, dom) for trig, name, dom in primary
            if trig not in seen and name.lower().startswith(needle)
        ]
        name_matches.sort(key=lambda r: (_POPULAR_RANK.get(r[0], 9999), len(r[0]), r[0]))
        for trig, name, dom in name_matches:
            seen.add(trig)
            results.append({"trigger": trig, "name": name, "domain": dom, "custom": False})
            if len(results) >= limit:
                return results

    return results


def size() -> int:
    return len(_load())
