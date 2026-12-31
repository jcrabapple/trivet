"""Feedback loop: log what was shown and what was clicked, then learn from it.

The design follows what Metarank gets right about ranking systems, minus its stack:

  impression event  -> which URLs appeared at which positions (NOT just clicks;
                       a click with no impression cannot be evaluated or debiased)
  interaction event -> which of those URLs was opened
  feature snapshot  -> the signals that produced the position, stored per row, so a
                       different weight set can be replayed offline without refetching
  position bias     -> clicks concentrate at the top, so raw CTR overstates top results;
                       report an examination-weighted estimate alongside it
  cold start        -> a URL with zero impressions must not be scored 0; rates are
                       smoothed toward a prior, and aggregation is per-domain because
                       per-URL counts are hopelessly sparse at this scale

Everything lands in the same SQLite file as the query cache. No Flink, no Kafka, no
Redis: one user, one process.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from typing import Any, Iterable

import db

# Prior CTR and pseudo-count for examination-weighted smoothing: a domain with
# 1 impression should not swing between 0% and 100%.
PRIOR_CTR = 0.35
PRIOR_WEIGHT = 8.0
MAX_EVAL_BOOKMARKS = 500
_LOG_COUNT = 0


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS impressions (
            impression_id TEXT NOT NULL,
            ts REAL NOT NULL,
            query TEXT NOT NULL,
            ranker TEXT NOT NULL,
            engines TEXT NOT NULL,
            position INTEGER NOT NULL,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            score REAL NOT NULL,
            features TEXT NOT NULL,
            is_test INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (impression_id, position)
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_imp_ts ON impressions(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_imp_query ON impressions(query)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_imp_dom ON impressions(is_test, domain)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS clicks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            impression_id TEXT NOT NULL,
            position INTEGER NOT NULL,
            url TEXT NOT NULL,
            is_test INTEGER NOT NULL DEFAULT 0,
            UNIQUE (impression_id, position)
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_click_imp ON clicks(impression_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_click_ts ON clicks(ts)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS eval_bookmarks (
            query      TEXT PRIMARY KEY,
            expected   TEXT NOT NULL,
            notes      TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS domain_stats (
            is_test         INTEGER NOT NULL,
            domain          TEXT NOT NULL,
            impressions     INTEGER NOT NULL DEFAULT 0,
            eff_impressions REAL NOT NULL DEFAULT 0.0,
            clicks          INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (is_test, domain)
        )""")
    if (conn.execute("SELECT 1 FROM domain_stats LIMIT 1").fetchone() is None
            and conn.execute("SELECT 1 FROM impressions LIMIT 1").fetchone() is not None):
        _backfill_domain_stats(conn)


def _backfill_domain_stats(conn: sqlite3.Connection) -> None:
    conn.execute("""
        INSERT INTO domain_stats (is_test, domain, impressions, eff_impressions, clicks)
        SELECT i.is_test,
               i.domain,
               COUNT(*) AS impressions,
               SUM(1.0 / (1.0 + 0.85 * MAX(0, i.position - 1))) AS eff_impressions,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        GROUP BY i.is_test, i.domain
    """)


def _apply_domain_stats_deltas(
    conn: sqlite3.Connection,
    deltas: dict[tuple[int, str], list[float]],
) -> None:
    for (is_test, domain), (d_impr, d_eff, d_clicks) in deltas.items():
        d_impr_i = int(d_impr)
        d_eff_f = float(d_eff)
        d_clicks_i = int(d_clicks)
        if d_impr_i == 0 and d_eff_f == 0.0 and d_clicks_i == 0:
            continue
        if d_impr_i > 0:
            conn.execute(
                "INSERT INTO domain_stats (is_test, domain, impressions, eff_impressions, clicks) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(is_test, domain) DO UPDATE SET "
                "impressions = impressions + excluded.impressions, "
                "eff_impressions = MAX(0.0, eff_impressions + excluded.eff_impressions), "
                "clicks = MAX(0, clicks + excluded.clicks)",
                (is_test, domain, d_impr_i, max(0.0, d_eff_f), max(0, d_clicks_i)),
            )
        else:
            conn.execute(
                "UPDATE domain_stats SET "
                "impressions = impressions + ?, "
                "eff_impressions = MAX(0.0, eff_impressions + ?), "
                "clicks = MAX(0, clicks + ?) "
                "WHERE is_test = ? AND domain = ?",
                (d_impr_i, d_eff_f, d_clicks_i, is_test, domain),
            )
            if d_impr_i < 0:
                conn.execute(
                    "DELETE FROM domain_stats WHERE is_test = ? AND domain = ? AND impressions <= 0",
                    (is_test, domain),
                )


def _conn():
    return db.open_db("feedback", _init_schema, busy_ms=3000)


def new_impression_id() -> str:
    return secrets.token_urlsafe(9)


RETENTION_DAYS = 90


def _prune(conn) -> None:
    """Impressions and clicks grow by `per` rows per search and were never removed."""
    cutoff = time.time() - RETENTION_DAYS * 86400
    try:
        deltas: dict[tuple[int, str], list[float]] = {}
        for is_test, domain, impr, eff, clicks in conn.execute(
            """
            SELECT i.is_test,
                   i.domain,
                   COUNT(*) AS impressions,
                   SUM(1.0 / (1.0 + 0.85 * MAX(0, i.position - 1))) AS eff_impressions,
                   SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
            FROM impressions i
            LEFT JOIN clicks c
              ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
            WHERE i.ts < ?
            GROUP BY i.is_test, i.domain
            """,
            (cutoff,),
        ):
            acc = deltas.setdefault((int(is_test), domain), [0, 0.0, 0])
            acc[0] -= int(impr or 0)
            acc[1] -= float(eff or 0.0)
            acc[2] -= int(clicks or 0)

        for is_test, domain, clicks in conn.execute(
            """
            SELECT i.is_test,
                   i.domain,
                   COUNT(*) AS clicks
            FROM clicks c
            JOIN impressions i
              ON i.impression_id = c.impression_id AND i.position = c.position AND i.is_test = c.is_test
            WHERE c.ts < ? AND i.ts >= ?
            GROUP BY i.is_test, i.domain
            """,
            (cutoff, cutoff),
        ):
            acc = deltas.setdefault((int(is_test), domain), [0, 0.0, 0])
            acc[2] -= int(clicks or 0)

        conn.execute("DELETE FROM impressions WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM clicks WHERE ts < ?", (cutoff,))
        if deltas:
            _apply_domain_stats_deltas(conn, deltas)
    except sqlite3.Error:
        pass


def log_impression(impression_id: str, query: str, ranker: str, engines: Iterable[str],
                   hits: list[Any], start_position: int = 1, is_test: bool = False) -> None:
    """Store the page that was shown, one row per position.

    `hits` are ranking.Ranked objects so each row keeps its feature vector: that is
    what makes offline replay possible later without paying the engines again.
    """
    global _LOG_COUNT
    rows = []
    now = time.time()
    for offset, item in enumerate(hits):
        hit = item.hit
        rows.append((impression_id, now, query, ranker, ",".join(sorted(engines)),
                     start_position + offset, hit.url, hit.domain,
                     float(item.score), json.dumps(item.features.as_dict()),
                     1 if is_test else 0))
    if not rows:
        return
    _LOG_COUNT += 1
    try:
        with _conn() as conn:
            new_positions = {row[5] for row in rows}
            existing_clicks = dict(conn.execute(
                "SELECT position, is_test FROM clicks WHERE impression_id = ?",
                (impression_id,),
            ).fetchall())
            existing_impr = conn.execute(
                "SELECT position, is_test, domain FROM impressions WHERE impression_id = ?",
                (impression_id,),
            ).fetchall()

            deltas: dict[tuple[int, str], list[float]] = {}
            for pos, old_is_test, old_domain in existing_impr:
                if pos in new_positions:
                    acc = deltas.setdefault((int(old_is_test), old_domain), [0, 0.0, 0])
                    acc[0] -= 1
                    acc[1] -= examination_probability(pos)
                    if existing_clicks.get(pos) == old_is_test:
                        acc[2] -= 1

            for row in rows:
                pos, new_domain, new_is_test = row[5], row[7], row[10]
                acc = deltas.setdefault((int(new_is_test), new_domain), [0, 0.0, 0])
                acc[0] += 1
                acc[1] += examination_probability(pos)
                if existing_clicks.get(pos) == new_is_test:
                    acc[2] += 1

            conn.executemany(
                "INSERT OR REPLACE INTO impressions (impression_id, ts, query, ranker, engines,"
                " position, url, domain, score, features, is_test)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
            _apply_domain_stats_deltas(conn, deltas)
            if _LOG_COUNT % 25 == 0:
                _prune(conn)
    except sqlite3.Error:
        pass   # telemetry must never break a search


def log_click(impression_id: str, position: int, url: str, is_test: bool = False) -> bool:
    """Record a click only when a matching impression row exists."""
    click_is_test = 1 if is_test else 0
    try:
        with _conn() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO clicks (ts, impression_id, position, url, is_test) "
                "SELECT ?, i.impression_id, i.position, ?, ? FROM impressions i "
                "WHERE i.impression_id = ? AND i.position = ?",
                (time.time(), url, click_is_test, impression_id, position),
            )
            if cur.rowcount > 0:
                row = conn.execute(
                    "SELECT domain, is_test FROM impressions WHERE impression_id = ? AND position = ?",
                    (impression_id, position),
                ).fetchone()
                if row is not None and row[1] == click_is_test:
                    conn.execute(
                        "UPDATE domain_stats SET clicks = clicks + 1 "
                        "WHERE is_test = ? AND domain = ?",
                        (click_is_test, row[0]),
                    )
                return True
            return False
    except sqlite3.Error:
        return False


# ------------------------------------------------------------------- aggregation
def examination_probability(position: int) -> float:
    """How likely a result at this position was looked at.

    Standard position-based examination model, normalized so position 1 = 1.0.
    Used to weight clicks when estimating CTR, because a click at position 1 is
    mostly evidence of position, not of quality.
    """
    return 1.0 / (1.0 + 0.85 * max(0, position - 1))


def position_report(include_test: bool = False) -> list[dict[str, Any]]:
    flt = "" if include_test else "WHERE i.is_test = 0"
    q = f"""
        SELECT i.position,
               COUNT(*) AS impressions,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        {flt}
        GROUP BY i.position ORDER BY i.position
    """
    try:
        with _conn() as conn:
            return [{"position": p, "impressions": n, "clicks": c,
                     "ctr": (c / n) if n else 0.0,
                     "exam": round(examination_probability(p), 3)}
                    for p, n, c in conn.execute(q)]
    except sqlite3.Error:
        return []


def domain_report(include_test: bool = False) -> list[dict[str, Any]]:
    """Examination-weighted smoothed CTR per domain, plus raw counts behind it.

    Weighting impressions by `examination_probability(position)` avoids punishing
    unexamined results shown at positions 6–10 while rewarding clicks on lower ranks.
    """
    if include_test:
        q = """
            SELECT domain,
                   SUM(impressions) AS impressions,
                   SUM(eff_impressions) AS eff_impressions,
                   SUM(clicks) AS clicks
            FROM domain_stats
            GROUP BY domain
            HAVING SUM(impressions) > 0
            ORDER BY impressions DESC
        """
    else:
        q = """
            SELECT domain, impressions, eff_impressions, clicks
            FROM domain_stats
            WHERE is_test = 0 AND impressions > 0
            ORDER BY impressions DESC
        """
    out = []
    try:
        with _conn() as conn:
            for domain, impressions, eff_impr, clicks in conn.execute(q):
                c = int(clicks or 0)
                impr = int(impressions or 0)
                eff = float(eff_impr or 0.0)
                smoothed = min(1.0, (c + PRIOR_CTR * PRIOR_WEIGHT) / (eff + PRIOR_WEIGHT))
                out.append({"domain": domain, "impressions": impr,
                            "eff_impressions": round(eff, 2),
                            "clicks": c,
                            "ctr": round(c / impr, 3) if impr else 0.0,
                            "smoothed_ctr": round(smoothed, 3)})
    except sqlite3.Error:
        return []
    return out


def totals(include_test: bool = False) -> dict[str, int]:
    flt = "" if include_test else "WHERE is_test = 0"   # single-table queries
    try:
        with _conn() as conn:
            impressions = conn.execute(
                f"SELECT COUNT(*) FROM impressions {flt}").fetchone()[0]
            clicks = conn.execute(f"SELECT COUNT(*) FROM clicks {flt}").fetchone()[0]
            sessions = conn.execute(
                f"SELECT COUNT(DISTINCT impression_id) FROM impressions {flt}").fetchone()[0]
        return {"impressions": impressions, "clicks": clicks, "pages": sessions}
    except sqlite3.Error:
        return {"impressions": 0, "clicks": 0, "pages": 0}


def load_replay_set(include_test: bool = False) -> list[dict[str, Any]]:
    """Impressions grouped per page, with the clicked positions for that page."""
    flt = "" if include_test else "AND i.is_test = 0"
    pages: dict[str, dict[str, Any]] = {}
    try:
        with _conn() as conn:
            for (iid, query, ranker, pos, url, domain, features) in conn.execute(
                    f"SELECT i.impression_id, i.query, i.ranker, i.position, i.url, i.domain, i.features "
                    f"FROM impressions i WHERE i.impression_id IN "
                    f"(SELECT DISTINCT impression_id FROM clicks {'WHERE is_test = 0' if not include_test else ''}) "
                    f"{flt} ORDER BY i.impression_id, i.position"):
                try:
                    feats = json.loads(features)
                except ValueError:
                    feats = {}
                page = pages.setdefault(iid, {"id": iid, "query": query, "ranker": ranker,
                                              "items": [], "clicked": set()})
                page["items"].append({"position": pos, "url": url, "domain": domain,
                                      "features": feats})
            for (iid, pos) in conn.execute(
                    f"SELECT impression_id, position FROM clicks c "
                    f"{'WHERE is_test = 0' if not include_test else ''}"):
                if iid in pages:
                    pages[iid]["clicked"].add(pos)
    except sqlite3.Error:
        return []
    return [p for p in pages.values() if p["clicked"]]


def zero_click_queries(limit: int = 20, include_test: bool = False) -> list[dict[str, Any]]:
    """Recent queries that produced impressions without any recorded clicks."""
    flt = "" if include_test else "WHERE i.is_test = 0"
    q = f"""
        SELECT i.query,
               COUNT(DISTINCT i.impression_id) AS pages,
               MAX(i.ts) AS last_ts,
               SUM(CASE WHEN c.id IS NOT NULL THEN 1 ELSE 0 END) AS clicks
        FROM impressions i
        LEFT JOIN clicks c
          ON c.impression_id = i.impression_id AND c.position = i.position AND c.is_test = i.is_test
        {flt}
        GROUP BY i.query
        HAVING clicks = 0
        ORDER BY last_ts DESC
        LIMIT ?
    """
    try:
        with _conn() as conn:
            rows = conn.execute(q, (max(1, min(100, limit)),)).fetchall()
    except sqlite3.Error:
        return []
    return [{"query": qry, "pages": int(pages), "last_ts": float(ts)}
            for qry, pages, ts, _ in rows]


def domain_affinity_from_rows(
    rows: Iterable[dict[str, Any]],
    min_impressions: int = 3,
) -> dict[str, float]:
    """Compute bounded per-domain click affinity deltas from domain_report() rows."""
    out: dict[str, float] = {}
    for r in rows:
        impr = r["impressions"]
        eff = float(r.get("eff_impressions", impr))
        clicks = r["clicks"]
        if impr < min_impressions:
            continue
        delta = (r["smoothed_ctr"] - PRIOR_CTR) * 0.45
        if delta > 0 and clicks >= 1:
            out[r["domain"]] = round(min(0.12, delta), 4)
        elif delta < 0 and clicks == 0 and impr >= max(5, min_impressions) and eff >= 3.0:
            out[r["domain"]] = round(max(-0.08, delta), 4)
    return out


def domain_affinity(min_impressions: int = 3, include_test: bool = False) -> dict[str, float]:
    """Bounded per-domain click affinity delta from examination-weighted smoothed CTR."""
    try:
        rows = domain_report(include_test=include_test)
    except sqlite3.Error:
        return {}
    return domain_affinity_from_rows(rows, min_impressions=min_impressions)


# --------------------------------------------------------------- eval bookmarks
def save_eval_query(query: str, expected: list[str], notes: str = "") -> dict[str, Any]:
    q = " ".join((query or "").split())[:240]
    if not q:
        raise ValueError("Query is required.")
    clean_exp = [s.strip() for s in expected if isinstance(s, str) and s.strip()][:10]
    if not clean_exp:
        raise ValueError("Provide at least one expected URL or substring.")
    clean_notes = " ".join((notes or "").split())[:240]
    now = time.time()
    try:
        with _conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO eval_bookmarks (query, expected, notes, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (q, json.dumps(clean_exp), clean_notes, now),
            )
            conn.execute(
                "DELETE FROM eval_bookmarks WHERE query NOT IN "
                "(SELECT query FROM eval_bookmarks ORDER BY updated_at DESC LIMIT ?)",
                (MAX_EVAL_BOOKMARKS,),
            )
    except sqlite3.Error as exc:
        raise ValueError(f"Could not save eval bookmark ({type(exc).__name__}).") from exc
    return {"query": q, "expected": clean_exp, "notes": clean_notes, "updated_at": now}


def list_eval_queries() -> list[dict[str, Any]]:
    try:
        with _conn() as conn:
            rows = conn.execute(
                "SELECT query, expected, notes, updated_at FROM eval_bookmarks ORDER BY updated_at DESC"
            ).fetchall()
    except sqlite3.Error:
        return []
    out: list[dict[str, Any]] = []
    for q, exp_raw, notes, ts in rows:
        try:
            exp = [str(x) for x in json.loads(exp_raw) if isinstance(x, str)]
        except ValueError:
            exp = []
        out.append({"query": q, "expected": exp, "notes": notes or "", "updated_at": ts})
    return out


def delete_eval_query(query: str) -> bool:
    q = " ".join((query or "").split())[:240]
    if not q:
        return False
    try:
        with _conn() as conn:
            cur = conn.execute("DELETE FROM eval_bookmarks WHERE query = ?", (q,))
            return cur.rowcount > 0
    except sqlite3.Error:
        return False


def export_eval_json() -> str:
    rows = [
        {"query": r["query"], "expected": r["expected"],
         **({"notes": r["notes"]} if r["notes"] else {})}
        for r in list_eval_queries()
    ]
    return json.dumps(rows, indent=2) + "\n"
