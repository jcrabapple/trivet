"""Grounded quick answers from one user-selected search provider.

Only question-mark searches call this module. Providers are deliberately not fused:
one engine writes the answer and supplies the citations that support it.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable

import httpx

TTL_SECONDS = float(os.environ.get("TRIVET_ANSWER_TTL", "900"))
MAX_ENTRIES = 128
MAX_DB_ENTRIES = 256
MAX_SOURCES = 8
MAX_ANSWER_CHARS = 8000
TIMEOUT_SECONDS = 35.0
# Ordered by the measured simple-question latency, with Exa first for its compact
# inline citations. Only configured members appear in Preferences.
PROVIDER_ORDER = ("exa", "perplexity", "tavily", "keenable", "linkup", "parallel", "valyu")
ENV_KEYS = {
    "exa": "EXA_API_KEY",
    "perplexity": "PERPLEXITY_API_KEY",
    "tavily": "TAVILY_API_KEY",
    "keenable": "KEENABLE_API_KEY",
    "linkup": "LINKUP_API_KEY",
    "parallel": "PARALLEL_API_KEY",
    "valyu": "VALYU_API_KEY",
}


@dataclass
class Citation:
    title: str
    url: str


@dataclass
class AnswerResult:
    engine: str
    text: str = ""
    citations: list[Citation] = field(default_factory=list)
    ms: int = 0
    error: str = ""
    cached_age: float | None = None
    cost_usd: float | None = None

    @property
    def ok(self) -> bool:
        return bool(self.text) and not self.error


@dataclass
class _Entry:
    created: float
    result: AnswerResult


_CACHE: OrderedDict[tuple[str, str], _Entry] = OrderedDict()


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS quick_answers (
            cache_key  TEXT PRIMARY KEY,
            engine     TEXT NOT NULL,
            query      TEXT NOT NULL,
            text       TEXT NOT NULL,
            citations  TEXT NOT NULL,
            created_at REAL NOT NULL
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_qa_created ON quick_answers(created_at)")


def _conn():
    import db
    return db.open_db("quick_answers", _init_schema)


def _db_key(engine: str, folded_q: str) -> str:
    return f"{engine}:{folded_q}"


def _db_get(engine: str, folded_q: str, now: float) -> _Entry | None:
    try:
        with _conn() as conn:
            row = conn.execute(
                "SELECT text, citations, created_at FROM quick_answers WHERE cache_key = ?",
                (_db_key(engine, folded_q),),
            ).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    text, cit_raw, created = row
    if now - created >= TTL_SECONDS:
        return None
    try:
        cits = [Citation(str(c[0]), str(c[1])) for c in json.loads(cit_raw)
                if isinstance(c, list) and len(c) == 2]
    except (ValueError, TypeError):
        cits = []
    return _Entry(float(created), AnswerResult(engine=engine, text=str(text), citations=cits))


def _db_put(engine: str, q_clean: str, result: AnswerResult, now: float) -> None:
    folded = q_clean.casefold()
    cits = json.dumps([[c.title, c.url] for c in result.citations])
    try:
        with _conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO quick_answers "
                "(cache_key, engine, query, text, citations, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (_db_key(engine, folded), engine, q_clean, result.text, cits, now),
            )
            conn.execute("DELETE FROM quick_answers WHERE created_at < ?", (now - TTL_SECONDS * 4,))
            conn.execute(
                "DELETE FROM quick_answers WHERE cache_key NOT IN "
                "(SELECT cache_key FROM quick_answers ORDER BY created_at DESC LIMIT ?)",
                (MAX_DB_ENTRIES,),
            )
    except sqlite3.Error:
        pass


def _peek_clean(engine: str, q_clean: str) -> AnswerResult | None:
    if not engine or not q_clean:
        return None
    key = (engine, q_clean.casefold())
    now = time.time()
    entry = _CACHE.get(key)
    if entry and now - entry.created < TTL_SECONDS:
        _CACHE.move_to_end(key)
        return replace(entry.result, ms=0, cached_age=max(0.0, now - entry.created))
    _CACHE.pop(key, None)
    db_entry = _db_get(engine, q_clean.casefold(), now)
    if db_entry is not None:
        _CACHE[key] = db_entry
        _CACHE.move_to_end(key)
        while len(_CACHE) > MAX_ENTRIES:
            _CACHE.popitem(last=False)
        return replace(db_entry.result, ms=0, cached_age=max(0.0, now - db_entry.created))
    return None


def peek_cached(engine: str, query: str) -> AnswerResult | None:
    """Return a non-expired cached answer without calling upstream providers."""
    return _peek_clean(engine, question(query))


def clear_cache() -> None:
    _CACHE.clear()
    try:
        with _conn() as conn:
            conn.execute("DELETE FROM quick_answers")
    except sqlite3.Error:
        pass


def triggered(query: str) -> bool:
    """Kagi-style explicit trigger: terminal question mark on a query with real content."""
    stripped = query.strip()
    if len(stripped) <= 1 or not stripped.endswith("?"):
        return False
    return any(ch.isalnum() for ch in question(stripped))


def question(query: str) -> str:
    return query.strip().rstrip("?").strip()[:512]


def available(engines: list) -> list:
    """Configured providers in stable preference order, never an unkeyed option."""
    by_name = {spec.name: spec for spec in engines}
    return [by_name[name] for name in PROVIDER_ORDER if name in by_name]


def _text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    value = re.sub(r"\n{3,}", "\n\n", value)
    if len(value) <= MAX_ANSWER_CHARS:
        return value
    return value[:MAX_ANSWER_CHARS].rsplit(" ", 1)[0].rstrip() + "…"


def _citation_from(row: Any) -> Citation | None:
    if isinstance(row, str):
        row = {"url": row, "title": row}
    if not isinstance(row, dict):
        return None
    raw_url = str(row.get("url") or row.get("link") or "").strip()
    title = row.get("title") or row.get("name") or row.get("text") or raw_url
    # Keep the provider's positions: inline [n] markers refer to this list.
    # Invalid entries become placeholders and are omitted from the visible
    # source list rather than shifting every later citation onto a new page.
    url = raw_url if raw_url.lower().startswith(("http://", "https://")) else ""
    return Citation(" ".join(str(title).split())[:240], url[:2048])


def _citations(rows: Any) -> list[Citation]:
    out: list[Citation] = []
    if not isinstance(rows, list):
        return out
    for row in rows:
        cit = _citation_from(row)
        if cit is None:
            continue
        out.append(cit)
        if len(out) >= MAX_SOURCES:
            break
    return out


def _indexed_citations(rows: list[Any]) -> list[Citation]:
    """Align citations by integer `id` (1-based or 0-based) so inline [n] stays exact."""
    int_rows = [r for r in rows if isinstance(r, dict)
                and isinstance(r.get("id"), int) and not isinstance(r.get("id"), bool)]
    if not int_rows:
        return _citations(rows)
    offset = 1 if min(r["id"] for r in int_rows) == 0 else 0
    indexed = [r for r in int_rows if 1 <= r["id"] + offset <= MAX_SOURCES]
    if not indexed:
        return _citations(rows)
    slots: list[Citation] = [Citation("", "") for _ in range(max(r["id"] + offset for r in indexed))]
    for row in indexed:
        cit = _citation_from(row)
        if cit is not None:
            slots[row["id"] + offset - 1] = cit
    return slots


def _responses_parts(data: dict[str, Any]) -> tuple[str, list[Citation], str]:
    """Extract text, citations, and error from an OpenAI Responses-style payload."""
    err = data.get("error")
    if err:
        msg = (err.get("message") or err.get("code") or "answer failed"
               if isinstance(err, dict) else str(err))
        return "", [], str(msg)[:80]

    output = data.get("output") if isinstance(data.get("output"), list) else []
    text = data.get("output_text") if isinstance(data.get("output_text"), str) else ""
    if not text.strip():
        parts: list[str] = []
        for item in output:
            if not isinstance(item, dict) or item.get("type") != "message":
                continue
            for block in item.get("content") or []:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
        text = "\n\n".join(parts)

    search_rows: list[Any] = []
    for item in output:
        if isinstance(item, dict) and item.get("type") == "search_results":
            rows = item.get("results")
            if isinstance(rows, list):
                search_rows.extend(rows)

    if search_rows:
        citations = _indexed_citations(search_rows)
    elif isinstance(data.get("citations"), list):
        citations = _indexed_citations(data["citations"])
    elif isinstance(data.get("search_results"), list):
        citations = _indexed_citations(data["search_results"])
    else:
        ann_rows: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for item in output:
            if not isinstance(item, dict) or item.get("type") != "message":
                continue
            for block in item.get("content") or []:
                if not isinstance(block, dict):
                    continue
                for ann in block.get("annotations") or []:
                    if not isinstance(ann, dict):
                        continue
                    if ann.get("type") not in (None, "url_citation"):
                        continue
                    url = ann.get("url") or ""
                    if isinstance(url, str) and url and url not in seen_urls:
                        seen_urls.add(url)
                        ann_rows.append(ann)
        citations = _citations(ann_rows)

    return _text(text), citations, ""


async def _exa(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://api.exa.ai/answer", headers={"x-api-key": key}, json={
        "query": query,
        "model": "exa-fast",
        "systemPrompt": ("Answer directly and concisely in at most three short paragraphs. "
                         "Use inline citation markers for factual claims."),
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    data = r.json()
    return AnswerResult("exa", _text(data.get("answer")), _citations(data.get("citations")))


async def _tavily(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://api.tavily.com/search",
                          headers={"Authorization": f"Bearer {key}"}, json={
        "query": query, "max_results": 5, "search_depth": "basic",
        "include_answer": "basic", "include_images": False,
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    data = r.json()
    return AnswerResult("tavily", _text(data.get("answer")), _citations(data.get("results")))


async def _keenable(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://agents.keenable.ai/v1/answer",
                          headers={"X-API-Key": key}, json={
        "query": query, "effort": "low",
        "system_prompt": "Answer directly and concisely in at most three short paragraphs.",
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    data = r.json()
    if data.get("error"):
        error = data["error"]
        code = error.get("code", "answer failed") if isinstance(error, dict) else str(error)
        return AnswerResult("keenable", error=str(code)[:80])
    return AnswerResult("keenable", _text(data.get("answer")), _citations(data.get("citations")))


async def _linkup(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://api.linkup.so/v1/search",
                          headers={"Authorization": f"Bearer {key}"}, json={
        "q": query, "depth": "standard", "outputType": "sourcedAnswer",
        "includeInlineCitations": True, "maxResults": 5,
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    data = r.json()
    return AnswerResult("linkup", _text(data.get("answer")), _citations(data.get("sources")))


async def _valyu(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    chunks: list[str] = []
    sources: list[Citation] = []
    final: dict[str, Any] = {}
    stream_error = ""
    async with client.stream("POST", "https://api.valyu.ai/v1/answer",
                             headers={"x-api-key": key}, json={
        "query": query, "search_type": "web", "fast_mode": True,
        "data_max_price": 0.10,
        "system_instructions": ("Answer directly and concisely in at most three short "
                                "paragraphs. Cite sources inline."),
    }, timeout=TIMEOUT_SECONDS) as r:
        if r.status_code != 200:
            await r.aread()
            r.raise_for_status()
        async for line in r.aiter_lines():
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            try:
                event = json.loads(line[6:])
            except ValueError:
                continue
            if isinstance(event.get("search_results"), list):
                sources = _citations(event["search_results"])
            for choice in event.get("choices") or []:
                if isinstance(choice, dict):
                    delta = choice.get("delta") or {}
                    if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                        chunks.append(delta["content"])
            if "cost" in event or "success" in event:
                final = event
            if event.get("error"):
                stream_error = str(event["error"])[:80]
    if not chunks and isinstance(final.get("contents"), str):
        chunks.append(final["contents"])
    if isinstance(final.get("search_results"), list):
        sources = _citations(final["search_results"])
    cost_usd = None
    cost_obj = final.get("cost")
    if isinstance(cost_obj, dict):
        raw_cost = cost_obj.get("total_deduction_dollars")
        if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool) and raw_cost >= 0:
            cost_usd = float(raw_cost)
    return AnswerResult("valyu", _text("".join(chunks)), sources, error=stream_error, cost_usd=cost_usd)


async def _perplexity(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://api.perplexity.ai/v1/agent",
                          headers={"Authorization": f"Bearer {key}"}, json={
        "effort": "fast",
        "input": query,
        "instructions": ("Answer directly and concisely in at most three short paragraphs. "
                         "Use inline citation markers for factual claims."),
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    text, citations, err = _responses_parts(r.json())
    return AnswerResult("perplexity", text, citations, error=err)


async def _parallel(client: httpx.AsyncClient, query: str, key: str) -> AnswerResult:
    r = await client.post("https://api.parallel.ai/v1/responses",
                          headers={"Authorization": f"Bearer {key}"}, json={
        "model": "parallel",
        "input": query,
        "instructions": ("Answer directly and concisely in at most three short paragraphs. "
                         "Cite sources inline."),
        "reasoning": {"effort": "low"},
    }, timeout=TIMEOUT_SECONDS)
    r.raise_for_status()
    text, citations, err = _responses_parts(r.json())
    return AnswerResult("parallel", text, citations, error=err)


ADAPTERS: dict[str, Callable] = {
    "exa": _exa,
    "perplexity": _perplexity,
    "tavily": _tavily,
    "keenable": _keenable,
    "linkup": _linkup,
    "parallel": _parallel,
    "valyu": _valyu,
}


def _http_error(status_code: int) -> str:
    if status_code in (401, 403):
        return "The provider rejected the API key or denied access."
    if status_code == 404:
        return "The provider's answer endpoint was not found."
    if status_code == 408:
        return "The answer provider took too long to respond."
    if status_code == 429:
        return "The answer provider is rate limiting requests right now."
    if 500 <= status_code < 600:
        return "The answer provider is temporarily unavailable."
    return "The answer provider could not process this request."


def _exception_error(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPError):
        return "Could not reach the answer provider."
    return "Received an unreadable response from the answer provider."


async def get(client: httpx.AsyncClient, engine: str, query: str,
              env: dict[str, str], use_cache: bool = True) -> AnswerResult:
    """Return one answer or a compact error; never break the surrounding search."""
    q_clean = question(query)
    key = (engine, q_clean.casefold())
    if use_cache:
        hit = _peek_clean(engine, q_clean)
        if hit is not None:
            return hit
    if not q_clean:
        return AnswerResult(engine, error="Enter a question with words or numbers to get a quick answer.")
    if engine not in ADAPTERS:
        return AnswerResult(engine, error="The selected answer provider is not supported.")
    api_key = env.get(ENV_KEYS[engine], "")
    if not api_key:
        return AnswerResult(engine, error="No API key is configured for this answer provider.")
    started = time.perf_counter()
    try:
        result = await asyncio.wait_for(ADAPTERS[engine](client, q_clean, api_key),
                                        timeout=TIMEOUT_SECONDS)
        result.ms = int((time.perf_counter() - started) * 1000)
        if not result.text and not result.error:
            result.error = "The provider returned an empty answer."
    except httpx.HTTPStatusError as exc:
        result = AnswerResult(engine, ms=int((time.perf_counter() - started) * 1000),
                              error=_http_error(exc.response.status_code))
    except (httpx.TimeoutException, asyncio.TimeoutError):
        result = AnswerResult(engine, ms=int((time.perf_counter() - started) * 1000),
                              error="The answer provider took too long to respond.")
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
        result = AnswerResult(engine, ms=int((time.perf_counter() - started) * 1000),
                              error=_exception_error(exc))
    if result.ok:
        saved_at = time.time()
        _CACHE[key] = _Entry(saved_at, replace(result))
        _CACHE.move_to_end(key)
        while len(_CACHE) > MAX_ENTRIES:
            _CACHE.popitem(last=False)
        _db_put(engine, q_clean, result, saved_at)
    return result
