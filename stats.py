"""Per-engine timing, cost, and monthly quota history in SQLite.

Tracks latency (p50/p95/mean/max), success rate, actual/estimated spend, and
calendar-month call counts across web, news, images, autocomplete, and quick
answers. All rows live in TRIVET_DB (owner-only 0600, WAL mode, 45-day retention).
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Iterable

import db

RETENTION_DAYS = 45
_WRITE_COUNT = 0

# Conservative per-1,000-call USD estimates used only when a provider does not
# report an exact per-call cost (Valyu reports exact `total_deduction_dollars`).
DEFAULT_COST_PER_1K: dict[str, float] = {
    "serper": 0.50,
    "brave": 5.00,
    "exa": 5.00,
    "tavily": 8.00,
    "linkup": 5.00,
    "parallel": 5.00,
    "perplexity": 5.00,
    "keenable": 3.00,
    "firecrawl": 2.00,
    "valyu": 10.00,
}

# Common free/starter monthly call allowances; override with TRIVET_QUOTAS JSON.
DEFAULT_MONTHLY_QUOTAS: dict[str, int] = {
    "tavily": 1000,
    "serper": 2500,
    "brave": 2000,
}


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS engine_timings (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            ts       REAL NOT NULL,
            engine   TEXT NOT NULL,
            ms       INTEGER NOT NULL,
            ok       INTEGER NOT NULL,
            error    TEXT,
            cost_usd REAL,
            kind     TEXT NOT NULL DEFAULT 'web'
        )""")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(engine_timings)").fetchall()}
    if "cost_usd" not in cols:
        conn.execute("ALTER TABLE engine_timings ADD COLUMN cost_usd REAL")
    if "kind" not in cols:
        conn.execute("ALTER TABLE engine_timings ADD COLUMN kind TEXT NOT NULL DEFAULT 'web'")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_eng_ts ON engine_timings(ts)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_eng_monthly_cov "
        "ON engine_timings(engine, ok, kind, ts, cost_usd)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_eng_summary_cov "
        "ON engine_timings(ts, id, engine, ms, ok, error)"
    )


def _conn():
    return db.open_db("engine_timings", _init_schema)


def _quotas() -> dict[str, int]:
    out = dict(DEFAULT_MONTHLY_QUOTAS)
    raw = os.environ.get("TRIVET_QUOTAS", "").strip()
    if raw:
        try:
            extra = json.loads(raw)
            if isinstance(extra, dict):
                for k, v in extra.items():
                    if isinstance(k, str) and isinstance(v, (int, float)) and v > 0:
                        out[k.lower()] = int(v)
        except ValueError:
            pass
    return out


def _estimate_cost(engine: str, ok: bool, reported: float | None, kind: str = "web") -> float:
    if reported is not None and reported >= 0:
        return float(reported)
    if not ok:
        return 0.0
    if kind == "suggest":
        # Autocomplete endpoints are free/included or much cheaper than full web search.
        return (DEFAULT_COST_PER_1K.get(engine, 0.0) * 0.1) / 1000.0
    return DEFAULT_COST_PER_1K.get(engine, 0.0) / 1000.0


def record(results: Iterable[Any], kind: str = "web") -> None:
    """Store one row per engine. Never raises: telemetry must not break a search."""
    global _WRITE_COUNT
    rows = []
    now = time.time()
    for r in results:
        if getattr(r, "skipped", False):
            continue          # not a measurement: the call never happened
        err = getattr(r, "error", None)
        if err and (err == "no key" or str(err).startswith("cooldown")):
            continue          # unkeyed or circuit breaker short-circuit: no upstream call made
        rows.append((
            now, r.name, int(r.ms), 1 if r.ok else 0, err,
            getattr(r, "cost_usd", None), kind,
        ))
    if not rows:
        return
    _WRITE_COUNT += 1
    try:
        with _conn() as conn:
            conn.executemany(
                "INSERT INTO engine_timings (ts, engine, ms, ok, error, cost_usd, kind) "
                "VALUES (?,?,?,?,?,?,?)",
                rows)
            if _WRITE_COUNT % 50 == 0:
                conn.execute("DELETE FROM engine_timings WHERE ts < ?",
                             (now - RETENTION_DAYS * 86400,))
    except sqlite3.Error:
        pass


def record_call(engine: str, ms: int, ok: bool, error: str | None = None,
                kind: str = "answer", cost_usd: float | None = None) -> None:
    """Record a single non-search upstream call (autocomplete or quick answer)."""
    global _WRITE_COUNT
    if not engine:
        return
    now = time.time()
    _WRITE_COUNT += 1
    try:
        with _conn() as conn:
            conn.execute(
                "INSERT INTO engine_timings (ts, engine, ms, ok, error, cost_usd, kind) "
                "VALUES (?,?,?,?,?,?,?)",
                (now, engine, int(ms), 1 if ok else 0, error or None, cost_usd, kind),
            )
            if _WRITE_COUNT % 50 == 0:
                conn.execute("DELETE FROM engine_timings WHERE ts < ?",
                             (now - RETENTION_DAYS * 86400,))
    except sqlite3.Error:
        pass


def _percentile_sorted(ordered: list[int], pct: float) -> int:
    if not ordered:
        return 0
    idx = min(len(ordered) - 1, int(round((pct / 100) * (len(ordered) - 1))))
    return ordered[idx]


def _percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    return _percentile_sorted(sorted(values), pct)


def summary(hours: int = 24) -> list[dict[str, Any]]:
    """Per-engine latency and reliability stats over the window."""
    since = time.time() - hours * 3600
    out: list[dict[str, Any]] = []
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT engine, ms, ok, error FROM engine_timings WHERE ts >= ? ORDER BY ts ASC, id ASC",
                (since,)).fetchall()
    except sqlite3.Error:
        return out
    by_engine: dict[str, dict[str, Any]] = {}
    for engine, ms, ok, error in rows:
        agg = by_engine.setdefault(engine, {"engine": engine, "samples": 0, "fails": 0,
                                            "times": [], "last_error": ""})
        agg["samples"] += 1
        if ok:
            agg["times"].append(int(ms))
        else:
            agg["fails"] += 1
            if error:
                agg["last_error"] = str(error)
    for agg in by_engine.values():
        times = agg.pop("times")
        if times:
            times.sort()
            agg["p50"] = _percentile_sorted(times, 50)
            agg["p95"] = _percentile_sorted(times, 95)
            agg["mean"] = int(sum(times) / len(times))
            agg["max"] = times[-1]
        else:
            agg["p50"] = 0
            agg["p95"] = 0
            agg["mean"] = 0
            agg["max"] = 0
        agg["success"] = round(100 * (agg["samples"] - agg["fails"]) / agg["samples"], 1) \
            if agg["samples"] else 0.0
        out.append(agg)
    out.sort(key=lambda a: (-a["samples"], a["engine"]))
    return out


def latest_health(hours: int = 24) -> dict[str, dict[str, Any]]:
    return {row["engine"]: row for row in summary(hours=hours)}


def monthly_summary(now: datetime | None = None) -> dict[str, Any]:
    """Calendar-month call counts, breakdown by mode, estimated spend, and quota bars."""
    ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    month_start = ref.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
    quotas = _quotas()
    by_eng: dict[str, dict[str, Any]] = {}
    try:
        with _conn() as conn:
            rows = conn.execute(
                """
                SELECT
                    engine,
                    ok,
                    kind,
                    COUNT(*),
                    SUM(CASE WHEN cost_usd IS NOT NULL AND cost_usd >= 0 THEN cost_usd ELSE 0.0 END),
                    SUM(CASE WHEN cost_usd IS NOT NULL AND cost_usd >= 0 THEN 1 ELSE 0 END),
                    MAX(CASE WHEN cost_usd IS NOT NULL THEN 1 ELSE 0 END)
                FROM engine_timings
                WHERE ts >= ?
                GROUP BY engine, ok, kind
                """,
                (month_start,),
            ).fetchall()
    except sqlite3.Error:
        rows = []

    for engine, ok, kind, calls, reported_sum, reported_cnt, has_reported in rows:
        agg = by_eng.setdefault(engine, {
            "engine": engine, "calls": 0, "ok_calls": 0,
            "by_kind": {"web": 0, "news": 0, "images": 0, "videos": 0, "suggest": 0, "answer": 0},
            "est_cost_usd": 0.0, "reported_cost": False,
        })
        agg["calls"] += calls
        if ok:
            agg["ok_calls"] += calls
        k = kind if kind in agg["by_kind"] else "web"
        agg["by_kind"][k] += calls
        if has_reported:
            agg["reported_cost"] = True
        est_cost = float(reported_sum or 0.0)
        unreported = calls - int(reported_cnt or 0)
        if ok and unreported > 0:
            est_cost += unreported * _estimate_cost(engine, True, None, kind=k)
        agg["est_cost_usd"] += est_cost

    items: list[dict[str, Any]] = []
    total_calls = 0
    total_cost = 0.0
    for agg in by_eng.values():
        q_lim = quotas.get(agg["engine"])
        agg["quota"] = q_lim
        agg["quota_pct"] = round(min(100.0, 100.0 * agg["calls"] / q_lim), 1) if q_lim else None
        agg["est_cost_usd"] = round(agg["est_cost_usd"], 4)
        total_calls += agg["calls"]
        total_cost += agg["est_cost_usd"]
        items.append(agg)
    items.sort(key=lambda r: (-r["calls"], r["engine"]))
    return {
        "month": ref.strftime("%B %Y"),
        "total_calls": total_calls,
        "total_est_cost_usd": round(total_cost, 4),
        "engines": items,
    }


def recent(limit: int = 50) -> list[dict[str, Any]]:
    """Last N engine calls, for a per-query view of variance."""
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT ts, engine, ms, ok FROM engine_timings ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
    except sqlite3.Error:
        return []
    return [{"ts": ts, "engine": e, "ms": ms, "ok": bool(ok)} for ts, e, ms, ok in rows]
