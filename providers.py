"""Engine adapters for trivet.

Every backend normalizes to `Hit`. Adapters never raise on a per-query failure:
they return an error string so one dead engine cannot take down a search, and so
a stale key is visible instead of silently returning zero results.
"""
from __future__ import annotations

import asyncio
import glob
import html as html_module
import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable

import httpx

UA = "trivet/0.2 (+local)"
# Infisical is optional: set both variables to pull keys from a vault as well as
# from files and the web UI. Unset means the integration is skipped entirely.
INFISICAL_PROJECT = os.environ.get("TRIVET_INFISICAL_PROJECT", "")
INFISICAL_TOKEN = os.path.expanduser(
    os.environ.get("TRIVET_INFISICAL_TOKEN_FILE", "~/.cache/trivet/infisical-token"))

TIME_RANGES = ("any", "day", "week", "month", "year")
_TIME_RANGE_DAYS: dict[str, int] = {"day": 1, "week": 7, "month": 31, "year": 366}
_BRAVE_FRESHNESS: dict[str, str] = {"day": "pd", "week": "pw", "month": "pm", "year": "py"}
_GOOGLE_QDR: dict[str, str] = {"day": "qdr:d", "week": "qdr:w", "month": "qdr:m", "year": "qdr:y"}


# ---------------------------------------------------------------- env loading
def _read_env_file(env: dict[str, str], path: str, *, overwrite: bool = False) -> None:
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export ") and len(line) > 7:
                    line = line[7:].strip()
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k and v:
                    if overwrite:
                        env[k] = v
                    else:
                        env.setdefault(k, v)
    except OSError:
        pass


def load_dotenv_into_environ(paths: list[str] | None = None) -> None:
    """Populate unset TRIVET_* / engine env vars from ~/.config/trivet/trivet.env and .env.

    Existing process environment variables always win (`setdefault`). Skipped
    automatically under pytest unless explicit `paths` are passed.
    """
    if paths is None:
        if os.environ.get("PYTEST_CURRENT_TEST"):
            return
        root_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        paths = [
            os.path.expanduser("~/.config/trivet/trivet.env"),
            root_env,
        ]
        cwd_env = os.path.abspath(".env")
        if cwd_env != root_env:
            paths.append(cwd_env)
    loaded: dict[str, str] = {}
    for p in paths:
        _read_env_file(loaded, p, overwrite=False)
    for k, v in loaded.items():
        if k not in os.environ or not os.environ[k]:
            os.environ[k] = v


def load_infisical(envs: tuple[str, ...] = ("prod", "dev"),
                   ttl: int = 3600) -> dict[str, str]:
    """Read engine API secrets from the Infisical project, cached on disk for an hour.

    Opt-in via TRIVET_INFISICAL_PROJECT + TRIVET_INFISICAL_TOKEN_FILE. The disk cache
    exists because two HTTPS round trips at import time delay every process start.
    """
    project = INFISICAL_PROJECT or os.environ.get("TRIVET_INFISICAL_PROJECT", "").strip()
    if not project:
        return {}
    token_path = os.path.expanduser(
        os.environ.get("TRIVET_INFISICAL_TOKEN_FILE", INFISICAL_TOKEN)
    )
    cache_dir = os.path.expanduser("~/.cache/trivet")
    cache_path = os.path.join(cache_dir, "secrets.json")
    try:
        with open(cache_path) as fh:
            cached = json.load(fh)
        if time.time() - cached.get("_ts", 0) < ttl:
            return {k: v for k, v in cached.items()
                    if not k.startswith("_") and k.endswith(("_API_KEY", "_API_TOKEN"))}
    except (OSError, ValueError):
        pass

    out: dict[str, str] = {}
    try:
        with open(token_path) as fh:
            token = fh.read().strip()
    except OSError:
        return out
    q_proj = urllib.parse.quote(project, safe="")
    for name in envs:
        q_env = urllib.parse.quote(name, safe="")
        url = (f"https://app.infisical.com/api/v3/secrets/raw"
               f"?workspaceId={q_proj}&environment={q_env}&secretPath=/")
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.load(resp)
        except Exception:  # noqa: BLE001 - Infisical down must not break search
            continue
        for s in data.get("secrets", []):
            key_name = s.get("secretKey") or ""
            val = s.get("secretValue") or ""
            if val and key_name.endswith(("_API_KEY", "_API_TOKEN")):
                out.setdefault(key_name, val)
    if out:
        try:
            os.makedirs(cache_dir, mode=0o700, exist_ok=True)
            fd = os.open(cache_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump({**out, "_ts": time.time()}, fh)
        except OSError:
            pass
    return out


def load_env_with_sources() -> tuple[dict[str, str], dict[str, str]]:
    """Layer env files, Infisical, keys entered in the web UI, then the process environment.

    Precedence is deliberate: a key typed into Settings beats a stale line in a
    dotfile or Infisical cache, and an explicit export beats all of them. Stored
    keys that cannot be decrypted (rotated secret) are skipped, so the remaining
    sources still apply.

    Returns (env, sources) where sources maps each key name to ".env",
    "infisical", "saved", or "env".
    """
    env: dict[str, str] = {}
    sources: dict[str, str] = {}
    root_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    env_files = [
        os.path.expanduser("~/.config/trivet/trivet.env"),
        root_env,
    ]
    cwd_env = os.path.abspath(".env")
    if cwd_env != root_env:
        env_files.append(cwd_env)
    env_files += sorted(glob.glob(os.path.expanduser("~/.config/environment.d/*.conf")))
    for path in env_files:
        before = dict(env)
        _read_env_file(env, path)
        for k, v in env.items():
            if v and before.get(k) != v:
                sources[k] = ".env"
    for k, v in load_infisical().items():
        if v:
            env[k] = v
            sources[k] = "infisical"
    try:
        import secrets_store
        for k, v in secrets_store.load().items():
            if v:
                env[k] = v
                sources[k] = "saved"
    except Exception:  # noqa: BLE001 - no cryptography or no DB is not fatal
        pass
    for k, v in os.environ.items():
        if k.endswith(("_API_KEY", "_API_TOKEN")) and v:
            env[k] = v
            sources[k] = "env"
    return env, sources


def load_env() -> dict[str, str]:
    """Return effective engine API keys layered from env files, Infisical, DB, and os.environ."""
    return load_env_with_sources()[0]


def key_metadata() -> dict[str, dict[str, Any]]:
    """Return safe per-key metadata (source, last4, stored, readable) without exposing full keys."""
    try:
        import secrets_store
        db_status = secrets_store.status()
    except Exception:  # noqa: BLE001 - no cryptography or no DB is not fatal
        db_status = {}
    env, sources = load_env_with_sources()
    combined: dict[str, dict[str, Any]] = {}
    all_keys = {name for spec in SPECS for name in spec.env} | set(db_status)
    for name in all_keys:
        db_info = db_status.get(name)
        val = env.get(name, "")
        src = sources.get(name, "")
        if val and src:
            entry: dict[str, Any] = {
                "last4": val[-4:],
                "source": src,
                "stored": db_info is not None,
                "readable": db_info.get("readable", True) if db_info is not None else True,
            }
            if db_info is not None:
                entry["updated_at"] = db_info["updated_at"]
            combined[name] = entry
        elif db_info is not None:
            entry = dict(db_info)
            entry["source"] = "saved"
            entry["stored"] = True
            entry["readable"] = db_info.get("readable", False)
            combined[name] = entry
    return combined


@dataclass
class QueryOpts:
    time_range: str = "any"       # any|day|week|month|year
    safesearch: str = "moderate"  # off|moderate|strict
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    exclude_terms: tuple[str, ...] = ()
    after_date: str = ""          # YYYY-MM-DD (from after: operator)
    before_date: str = ""         # YYYY-MM-DD (from before: operator)
    indie_web: bool = False       # steer upstream retrieval toward personal blogs/indie sites


def _indie_query(query: str, opts: QueryOpts) -> str:
    """Nudge keyword/RAG engines toward personal blogs and essays in Indie Web mode."""
    if not opts.indie_web:
        return query
    low = query.lower()
    if any(tok in low for tok in ("site:", "blog", "essay", "notes", "personal")):
        return query
    return f"{query} (blog OR essay OR notes)"


def _scoped_query(query: str, opts: QueryOpts, max_sites: int = 8) -> str:
    """Append compact site:/-site:/-term/date clauses for query-string engines."""
    base = _indie_query(query, opts)
    parts = [base]
    low = base.lower()
    if opts.include_domains and "site:" not in low:
        sites = [d for d in opts.include_domains if d and not d.endswith(".")][:max_sites]
        if sites:
            clause = ("(" + " OR ".join(f"site:{d}" for d in sites) + ")"
                      if len(sites) > 1 else f"site:{sites[0]}")
            parts.append(clause)
    if opts.exclude_domains:
        cap_exc = 6 if opts.indie_web else 4
        excs = [d for d in opts.exclude_domains if d and not d.endswith(".")][:cap_exc]
        for d in excs:
            tok = f"-site:{d}"
            if tok.lower() not in low:
                parts.append(tok)
    if opts.exclude_terms:
        for term in opts.exclude_terms[:6]:
            tok = f'-"{term}"' if " " in term else f"-{term}"
            if tok.lower() not in low:
                parts.append(tok)
    if opts.after_date and "after:" not in low:
        parts.append(f"after:{opts.after_date}")
    if opts.before_date and "before:" not in low:
        parts.append(f"before:{opts.before_date}")
    combined = " ".join(parts)
    return combined if len(combined) <= 450 else base


def _since_iso(time_range: str) -> str | None:
    days = _TIME_RANGE_DAYS.get(time_range)
    if not days:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _since_date(time_range: str) -> str | None:
    since = _since_iso(time_range)
    return since[:10] if since else None


@dataclass
class Hit:
    title: str
    url: str
    snippet: str = ""
    engine: str = ""
    rank: int = 0
    score: float | None = None
    published: str | None = None
    image_url: str = ""
    thumb_url: str = ""
    width: int = 0
    height: int = 0
    source_name: str = ""
    duration: str = ""
    channel: str = ""
    views: int | None = None


@dataclass
class EngineResult:
    name: str
    ok: bool
    hits: list[Hit] = field(default_factory=list)
    ms: int = 0
    error: str | None = None
    cost_usd: float | None = None
    # deep engines can be held back when the fast tier already filled the page;
    # "skipped" is not "failed" and must not be counted as one
    skipped: bool = False
    cooldown_s: float | None = None


def _clean(text: Any, limit: int = 240) -> str:
    """Normalize engine text for display: drop markdown artifacts, keep whole words.

    Agentic engines return page markdown, so snippets arrive with `####`, `**bold**`
    and `](url)` residue that looks like a bug in a search result. Truncate on a word
    boundary with an ellipsis so lines never end mid-parenthesis.
    """
    if not text:
        return ""
    s = " ".join(str(text).split())
    s = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", s)   # [text](url) -> text
    if "<" in s:                                          # engine descriptions ship HTML
        s = re.sub(r"<[^>]{1,1000}>", " ", s)
    if "&" in s:                                          # unescape entities even without tags
        s = html_module.unescape(s)
    s = re.sub(r"[#*`>]+", "", s)                         # markdown punctuation
    s = re.sub(r"(?:\|[\s:]*-{2,}[\s:]*)+\|?", " ", s)    # markdown table dividers
    if s.count("|") >= 3:                                  # markdown table cell pipes
        s = s.replace("|", " ")
    s = re.sub(r"(?<![a-zA-Z0-9])_+|_+(?![a-zA-Z0-9])", "", s)  # keep snake_case intact
    s = " ".join(s.split()).lstrip("-–—•·|,;: ")          # list/bullet residue
    if len(s) <= limit:
        return s
    head = s[:limit]
    cut = head.rsplit(" ", 1)[0].rstrip(",;:-(")
    if len(cut) < limit // 2:
        cut = head.rstrip(",;:-(")
    return cut + "…"


_ALLOWED_SCHEMES = ("http://", "https://")
_REL_AGE_RE = re.compile(
    r"^(?:(\d+)\s*|(an?)\s+)"
    r"(?:(second|sec|minute|min|hour|hr|day|week|wk|month|mo|year|yr)s?"
    r"|(s|m|h|d|w|y))\s+ago$",
    re.IGNORECASE,
)
_REL_UNIT_HOURS = {
    "second": 1 / 3600, "sec": 1 / 3600, "s": 1 / 3600,
    "minute": 1 / 60, "min": 1 / 60, "m": 1 / 60,
    "hour": 1.0, "hr": 1.0, "h": 1.0,
    "day": 24.0, "d": 24.0,
    "week": 168.0, "wk": 168.0, "w": 168.0,
    "month": 730.0, "mo": 730.0,
    "year": 8760.0, "yr": 8760.0, "y": 8760.0,
}


def parse_signed_age_hours(raw: str | None, now: float | None = None) -> float | None:
    """Parse ISO, RFC-2822, calendar, or relative date strings into signed hours old.

    Negative values indicate timestamps in the future relative to ``now``.
    """
    if not raw:
        return None
    text = " ".join(str(raw).strip().split())
    if not text:
        return None
    low = text.lower()
    if low == "just now":
        return 0.05
    if low == "today":
        return 0.0
    if low == "yesterday":
        return 24.0
    m = _REL_AGE_RE.match(low)
    if m:
        qty = float(m.group(1)) if m.group(1) else 1.0
        unit = (m.group(3) or m.group(4)).lower()
        return qty * _REL_UNIT_HOURS[unit]

    ref = now if now is not None else time.time()
    dt: datetime | None = None
    # ISO 8601 (with Z, offset, or naive UTC such as Brave's page_age)
    iso_text = (text[:-1] + "+00:00") if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_text)
    except ValueError:
        pass
    # RFC 2822 (Tavily's "Tue, 10 Nov 2026 11:00:00 GMT")
    if dt is None and "," in text:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            pass
    if dt is None:
        for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %b %Y", "%d %B %Y"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (ref - dt.timestamp()) / 3600.0


def parse_age_hours(raw: str | None, now: float | None = None) -> float | None:
    """Parse ISO, RFC-2822, calendar, or relative date strings into non-negative hours old."""
    hrs = parse_signed_age_hours(raw, now=now)
    return max(0.0, hrs) if hrs is not None else None


def fmt_news_age(raw: str | None, now: float | None = None) -> str:
    """Uniform age label for news rows: relative inside 14 days, date beyond."""
    if not raw:
        return ""
    hrs = parse_age_hours(raw, now=now)
    if hrs is None:
        return str(raw).strip()
    if hrs < 1 / 60:
        return "just now"
    if hrs < 1.0:
        return f"{max(1, round(hrs * 60))}m ago"
    if hrs < 48.0:
        return f"{max(1, round(hrs))}h ago"
    if hrs < 14 * 24.0:
        return f"{max(2, round(hrs / 24.0))}d ago"
    ref = now if now is not None else time.time()
    dt = datetime.fromtimestamp(ref - hrs * 3600.0, tz=timezone.utc)
    return dt.strftime("%d %b %Y")


def fmt_video_age(raw: str | None, now: float | None = None) -> str:
    """Human-friendly relative age label for video cards."""
    if not raw:
        return ""
    hrs = parse_age_hours(raw, now=now)
    if hrs is None:
        return str(raw).strip()
    if hrs < 1 / 60:
        return "just now"
    if hrs < 1.0:
        m = max(1, round(hrs * 60))
        return f"{m}m ago"
    if hrs < 48.0:
        h = max(1, round(hrs))
        return f"{h}h ago"
    days = round(hrs / 24.0)
    if days < 30:
        return f"{max(2, days)} days ago"
    months = round(hrs / 730.0)
    if months < 12:
        m = max(1, months)
        return "1 month ago" if m == 1 else f"{m} months ago"
    years = max(1, round(hrs / 8760.0))
    return "1 year ago" if years == 1 else f"{years} years ago"


_ISO_DUR_RE = re.compile(r"^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$", re.IGNORECASE)
_CLOCK_DUR_RE = re.compile(r"^(?:(\d+):)?(\d{1,2}):(\d{2})$")
_WORD_DUR_RE = re.compile(
    r"^(?:(\d+)\s*h(?:ours?|rs?)?\s*)?(?:(\d+)\s*m(?:in(?:ute)?s?)?\s*)?(?:(\d+)\s*s(?:ec(?:ond)?s?)?)?$",
    re.IGNORECASE,
)


def parse_duration_seconds(raw: Any) -> int | None:
    """Parse MM:SS, H:MM:SS, ISO 8601 (PT14M28S), or integer seconds into seconds."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        secs = int(raw)
        return secs if secs >= 0 else None
    text = str(raw).strip()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    m = _CLOCK_DUR_RE.match(text)
    if m:
        h = int(m.group(1) or 0)
        mins = int(m.group(2))
        secs = int(m.group(3))
        return h * 3600 + mins * 60 + secs
    m = _ISO_DUR_RE.match(text)
    if m and any(m.groups()):
        return int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)
    m = _WORD_DUR_RE.match(text)
    if m and any(m.groups()):
        return int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)
    return None


def _format_duration(raw: Any) -> str:
    """Normalize a duration into a compact clock string (e.g. 14:28 or 1:02:15)."""
    secs = parse_duration_seconds(raw)
    if secs is None:
        return _clean(raw, 24) if raw else ""
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m}:{s:02d}"


def _parse_views(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        n = int(raw)
        return n if n >= 0 else None
    s = str(raw).strip().replace(",", "").replace("_", "")
    if s.isdigit():
        return int(s)
    return None


def _strip_leading_title(snippet: str, title: str) -> str:
    """Drop a repeated headline from the front of markdown-derived news snippets."""
    if not snippet or not title:
        return snippet
    for head in (title, title.split(" - ")[0], title.split(" | ")[0]):
        h = head.rstrip("….").strip()
        if len(h) >= 12 and snippet.lower().startswith(h.lower()):
            rest = snippet[len(h):].lstrip(" -–—·:|,.")
            if rest:
                return rest
    return snippet


def _hits(items, engine: str, *, url_key="url", title_key="title",
          snippet_keys=("highlights", "snippet", "description", "content", "text", "excerpt", "excerpts"),
          published_key: str | tuple[str, ...] | None = None) -> list[Hit]:
    pub_keys: tuple[str, ...] = (
        (published_key,) if isinstance(published_key, str)
        else tuple(published_key) if published_key
        else ()
    )
    out: list[Hit] = []
    for i, it in enumerate(items or [], start=1):
        if not isinstance(it, dict):
            continue
        url = str(it.get(url_key) or it.get("link") or it.get("href") or "").strip()
        if "google.com/url?" in url.lower():
            from urllib.parse import parse_qs, urlsplit
            qs = parse_qs(urlsplit(url).query)
            target = (qs.get("url") or qs.get("q") or [""])[0].strip()
            if target.lower().startswith(_ALLOWED_SCHEMES):
                url = target
            else:
                continue      # opaque tracking redirect wrapper (e.g. q=CAES...)
        if not url.lower().startswith(_ALLOWED_SCHEMES):
            continue          # a javascript: or data: URL is never a search result
        title = _clean(it.get(title_key) or it.get("name") or url, 200)
        snippet = ""
        for sk in snippet_keys:
            val = it.get(sk)
            if val:
                if isinstance(val, list):
                    val = " ".join(str(x) for x in val)
                snippet = _clean(_strip_leading_title(_clean(val, 600), title), 240)
                if snippet:
                    break
        raw_score = it.get("score")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            alt_score = it.get("relevance_score")
            raw_score = (alt_score if (not isinstance(alt_score, bool)
                                       and isinstance(alt_score, (int, float))) else None)
        published: str | None = None
        for pk in pub_keys:
            pval = it.get(pk)
            if pval is not None:
                sval = str(pval).strip()
                if sval:
                    published = sval
                    break
        out.append(Hit(
            title=title,
            url=url,
            snippet=snippet,
            engine=engine,
            rank=i,
            score=float(raw_score) if raw_score is not None else None,
            published=published,
        ))
    return out


def _pos_int(val: Any) -> int:
    try:
        n = int(val)
        return n if n > 0 else 0
    except (TypeError, ValueError):
        return 0


def _image_hit(rank: int, engine: str, *, title: Any, page_url: Any,
               image_url: Any, thumb_url: Any = None,
               width: Any = 0, height: Any = 0) -> Hit | None:
    img = str(image_url or "").strip()
    if not img.lower().startswith(_ALLOWED_SCHEMES):
        return None
    thumb = str(thumb_url or img).strip()
    if not thumb.lower().startswith(_ALLOWED_SCHEMES):
        thumb = img
    page = str(page_url or img).strip()
    if not page.lower().startswith(_ALLOWED_SCHEMES):
        page = img
    return Hit(
        title=_clean(title or page, 160),
        url=page,
        engine=engine,
        rank=rank,
        image_url=img,
        thumb_url=thumb,
        width=_pos_int(width),
        height=_pos_int(height),
    )


def _video_hit(rank: int, engine: str, *, title: Any, url: Any,
               snippet: Any = "", thumb_url: Any = None,
               published: Any = None, duration: Any = "",
               channel: Any = "", views: Any = None,
               source_name: Any = "") -> Hit | None:
    page = str(url or "").strip()
    if not page.lower().startswith(_ALLOWED_SCHEMES):
        return None
    thumb = str(thumb_url or "").strip()
    if not thumb.lower().startswith(_ALLOWED_SCHEMES):
        thumb = ""
    clean_title = _clean(title or page, 200)
    clean_snip = _strip_leading_title(_clean(snippet), clean_title) if snippet else ""
    return Hit(
        title=clean_title,
        url=page,
        snippet=clean_snip,
        engine=engine,
        rank=rank,
        published=str(published).strip() if published else None,
        thumb_url=thumb,
        source_name=_clean(source_name, 80) if source_name else "",
        duration=_format_duration(duration),
        channel=_clean(channel, 80) if channel else "",
        views=_parse_views(views),
    )


def _news_hits(
    items,
    engine: str,
    *,
    url_keys: tuple[str, ...] = ("url",),
    snippet_keys: tuple[str, ...] = ("snippet",),
    published_keys: tuple[str, ...] = ("date",),
    source_fn: Callable[[dict[str, Any]], Any] | None = None,
) -> list[Hit]:
    out: list[Hit] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        url = str(next((it.get(k) for k in url_keys if it.get(k)), "")).strip()
        if not url.lower().startswith(_ALLOWED_SCHEMES):
            continue
        title = _clean(it.get("title") or url, 200)
        raw_snip = next((it.get(k) for k in snippet_keys if it.get(k)), "")
        published = next((it.get(k) for k in published_keys if it.get(k)), None)
        out.append(Hit(
            title=title,
            url=url,
            snippet=_strip_leading_title(_clean(raw_snip), title),
            engine=engine,
            rank=len(out) + 1,
            published=published,
            source_name=_clean(source_fn(it), 80) if source_fn else "",
        ))
    return out


async def _serper_post(client, endpoint: str, query: str, num: int,
                       key: str, opts: QueryOpts) -> dict[str, Any]:
    body: dict[str, Any] = {"q": _scoped_query(query, opts), "num": num}
    tbs = _GOOGLE_QDR.get(opts.time_range)
    if tbs:
        body["tbs"] = tbs
    if opts.safesearch == "strict":
        body["safe"] = "active"
    r = await client.post(f"https://google.serper.dev/{endpoint}",
                          headers={"X-API-KEY": key}, json=body)
    r.raise_for_status()
    return r.json()


async def _firecrawl_post(client, query: str, limit: int, key: str, opts: QueryOpts,
                          *, sources: list[str] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"query": _scoped_query(query, opts), "limit": limit}
    if sources is not None:
        body["sources"] = sources
    tbs = _GOOGLE_QDR.get(opts.time_range)
    if tbs:
        body["tbs"] = tbs
    # no key is a valid configuration today, and "Bearer " with an empty value is a
    # protocol error rather than a 401, so the header has to be conditional
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    r = await client.post("https://api.firecrawl.dev/v2/search",
                          headers=headers, json=body)
    r.raise_for_status()
    return r.json()


# ------------------------------------------------------------------- adapters
async def keenable(client, query, limit, key, opts: QueryOpts):
    q = _scoped_query(query, opts)
    r = await client.post(
        "https://api.keenable.ai/v1/search",
        headers={"Authorization": f"Bearer {key}", "X-Keenable-Title": UA},
        json={"query": q, "max_results": limit},
    )
    r.raise_for_status()
    return _hits(r.json().get("results"), "keenable",
                 published_key=("published_date", "publishedDate", "publish_date", "date")), None


async def exa(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "query": query, "numResults": limit, "type": "auto",
        "contents": {"text": {"maxCharacters": 500}},
    }
    if opts.indie_web:
        body["category"] = "personal site"
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["startPublishedDate"] = since
    if opts.before_date:
        body["endPublishedDate"] = f"{opts.before_date}T23:59:59Z"
    if opts.include_domains:
        body["includeDomains"] = list(opts.include_domains)
    if opts.exclude_domains:
        body["excludeDomains"] = list(opts.exclude_domains)
    r = await client.post("https://api.exa.ai/search",
                          headers={"x-api-key": key}, json=body)
    r.raise_for_status()
    return _hits(r.json().get("results"), "exa", published_key="publishedDate"), None


async def valyu(client, query, limit, key, opts: QueryOpts):
    q = _scoped_query(query, opts)
    r = await client.post(
        "https://api.valyu.ai/v1/search",
        headers={"x-api-key": key},
        json={"query": q, "search_type": "web", "max_num_results": limit},
    )
    r.raise_for_status()
    body = r.json()
    return (_hits(body.get("results"), "valyu", published_key="publication_date"),
            body.get("total_deduction_dollars"))


async def brave(client, query, limit, key, opts: QueryOpts):
    q = _scoped_query(query, opts)
    params: dict[str, Any] = {"q": q, "count": min(limit, 20)}
    freshness = _BRAVE_FRESHNESS.get(opts.time_range)
    if freshness:
        params["freshness"] = freshness
    if opts.safesearch in ("off", "moderate", "strict"):
        params["safesearch"] = opts.safesearch
    r = await client.get("https://api.search.brave.com/res/v1/web/search",
                         headers={"X-Subscription-Token": key, "Accept": "application/json"},
                         params=params)
    r.raise_for_status()
    return _hits((r.json().get("web") or {}).get("results"), "brave",
                 published_key="age"), None


async def tavily(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {"query": query, "max_results": limit, "search_depth": "basic"}
    days = _TIME_RANGE_DAYS.get(opts.time_range)
    if days:
        body["days"] = days
    if opts.include_domains:
        body["include_domains"] = list(opts.include_domains)
    if opts.exclude_domains:
        body["exclude_domains"] = list(opts.exclude_domains)
    r = await client.post("https://api.tavily.com/search",
                          headers={"Authorization": f"Bearer {key}"}, json=body)
    r.raise_for_status()
    return _hits(r.json().get("results"), "tavily", published_key="published_date"), None


async def linkup(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {"q": query, "depth": "standard", "outputType": "searchResults"}
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["fromDate"] = since
    if opts.before_date:
        body["toDate"] = f"{opts.before_date}T23:59:59Z"
    if opts.include_domains:
        body["includeDomains"] = list(opts.include_domains)
    if opts.exclude_domains:
        body["excludeDomains"] = list(opts.exclude_domains)
    r = await client.post("https://api.linkup.so/v1/search",
                          headers={"Authorization": f"Bearer {key}"}, json=body)
    r.raise_for_status()
    data = r.json()
    return _hits(data.get("results") if isinstance(data, dict) else data, "linkup",
                 published_key=("published_date", "publishedDate", "date", "publish_date")), None


async def parallel(client, query, limit, key, opts: QueryOpts):
    adv: dict[str, Any] = {"max_results": min(limit, 20)}
    policy: dict[str, Any] = {}
    after = opts.after_date or _since_date(opts.time_range)
    if after:
        policy["after_date"] = after
    if opts.include_domains:
        policy["include_domains"] = list(opts.include_domains)[:10]
    if opts.exclude_domains:
        policy["exclude_domains"] = list(opts.exclude_domains)[:10]
    if policy:
        adv["source_policy"] = policy
    objective = (
        f"Find personal blog posts, independent websites, and human essays about {query}. "
        "Prefer independent authors over mainstream news, encyclopedias, and corporate sites."
        if opts.indie_web else query
    )
    queries = (
        [f"{query} blog", f"{query} personal site OR essay OR notes"]
        if opts.indie_web else [query]
    )
    r = await client.post(
        "https://api.parallel.ai/v1/search",
        headers={"x-api-key": key},
        json={
            "objective": objective,
            "search_queries": queries,
            "mode": "fast",
            "advanced_settings": adv,
        },
    )
    r.raise_for_status()
    body = r.json()
    return _hits(body.get("results") or body.get("data"), "parallel",
                 published_key="publish_date"), None


async def perplexity(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "query": _indie_query(query, opts),
        "max_results": min(limit, 20),
        "search_type": "web",
    }
    if opts.time_range in ("day", "week", "month", "year"):
        body["search_recency_filter"] = opts.time_range
    if opts.include_domains:
        body["search_domain_filter"] = list(opts.include_domains)[:20]
    elif opts.exclude_domains:
        body["search_domain_filter"] = [f"-{d}" for d in opts.exclude_domains[:20]]
    r = await client.post(
        "https://api.perplexity.ai/search",
        headers={"Authorization": f"Bearer {key}"},
        json=body,
    )
    r.raise_for_status()
    return _hits(r.json().get("results"), "perplexity", published_key="date"), None


async def serper(client, query, limit, key, opts: QueryOpts):
    payload = await _serper_post(client, "search", query, limit, key, opts)
    return _hits(payload.get("organic"), "serper",
                 published_key=("date", "published_date", "publishedDate")), None


async def firecrawl(client, query, limit, key, opts: QueryOpts):
    payload = await _firecrawl_post(client, query, limit, key, opts)
    data = payload.get("data") or []
    if isinstance(data, dict):
        data = data.get("web") or []
    return _hits(data, "firecrawl",
                 published_key=("date", "published_date", "publishedDate", "publish_date")), None


# ------------------------------------------------------------ image adapters
async def brave_images(client, query, limit, key, opts: QueryOpts):
    params: dict[str, Any] = {"q": _scoped_query(query, opts), "count": min(limit, 100)}
    freshness = _BRAVE_FRESHNESS.get(opts.time_range)
    if freshness:
        params["freshness"] = freshness
    # Brave's image endpoint rejects safesearch="moderate" with HTTP 422; only
    # "off" and "strict" exist in its enum.
    params["safesearch"] = "off" if opts.safesearch == "off" else "strict"
    r = await client.get("https://api.search.brave.com/res/v1/images/search",
                         headers={"X-Subscription-Token": key, "Accept": "application/json"},
                         params=params)
    r.raise_for_status()
    out: list[Hit] = []
    for i, it in enumerate(r.json().get("results") or [], start=1):
        if not isinstance(it, dict):
            continue
        props = it.get("properties") or {}
        thumb = it.get("thumbnail") or {}
        h = _image_hit(
            len(out) + 1, "brave",
            title=it.get("title"),
            page_url=it.get("url"),
            image_url=props.get("url"),
            thumb_url=thumb.get("src"),
            width=props.get("width") or thumb.get("width"),
            height=props.get("height") or thumb.get("height"),
        )
        if h:
            out.append(h)
    return out, None


async def serper_images(client, query, limit, key, opts: QueryOpts):
    payload = await _serper_post(client, "images", query, min(limit, 100), key, opts)
    out: list[Hit] = []
    for it in payload.get("images") or []:
        if not isinstance(it, dict):
            continue
        h = _image_hit(
            len(out) + 1, "serper",
            title=it.get("title"),
            page_url=it.get("link"),
            image_url=it.get("imageUrl"),
            thumb_url=it.get("thumbnailUrl"),
            width=it.get("imageWidth") or it.get("thumbnailWidth"),
            height=it.get("imageHeight") or it.get("thumbnailHeight"),
        )
        if h:
            out.append(h)
    return out, None


async def firecrawl_images(client, query, limit, key, opts: QueryOpts):
    payload = await _firecrawl_post(client, query, min(limit, 50), key, opts, sources=["images"])
    data = payload.get("data") or {}
    items = data.get("images") if isinstance(data, dict) else []
    out: list[Hit] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        h = _image_hit(
            len(out) + 1, "firecrawl",
            title=it.get("title"),
            page_url=it.get("url"),
            image_url=it.get("imageUrl"),
            width=it.get("imageWidth"),
            height=it.get("imageHeight"),
        )
        if h:
            out.append(h)
    return out, None


# ------------------------------------------------------------- news adapters
async def exa_news(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "query": query, "category": "news", "numResults": limit, "type": "auto",
        "contents": {"highlights": {"numSentences": 2, "highlightsPerUrl": 1}},
    }
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["startPublishedDate"] = since
    if opts.before_date:
        body["endPublishedDate"] = f"{opts.before_date}T23:59:59Z"
    if opts.include_domains:
        body["includeDomains"] = list(opts.include_domains)
    if opts.exclude_domains:
        body["excludeDomains"] = list(opts.exclude_domains)
    r = await client.post("https://api.exa.ai/search",
                          headers={"x-api-key": key}, json=body)
    r.raise_for_status()
    return _hits(r.json().get("results"), "exa", published_key="publishedDate"), None


async def brave_news(client, query, limit, key, opts: QueryOpts):
    params: dict[str, Any] = {"q": _scoped_query(query, opts), "count": min(limit, 20)}
    freshness = _BRAVE_FRESHNESS.get(opts.time_range)
    if freshness:
        params["freshness"] = freshness
    if opts.safesearch in ("off", "moderate", "strict"):
        params["safesearch"] = opts.safesearch
    r = await client.get("https://api.search.brave.com/res/v1/news/search",
                         headers={"X-Subscription-Token": key, "Accept": "application/json"},
                         params=params)
    r.raise_for_status()
    return _news_hits(
        r.json().get("results"), "brave",
        snippet_keys=("description",),
        published_keys=("page_age", "age"),
        source_fn=lambda it: it["profile"].get("name") if isinstance(it.get("profile"), dict) else "",
    ), None


async def tavily_news(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "query": query, "topic": "news", "max_results": limit, "search_depth": "basic",
    }
    days = _TIME_RANGE_DAYS.get(opts.time_range)
    if days:
        body["days"] = days
    if opts.include_domains:
        body["include_domains"] = list(opts.include_domains)
    if opts.exclude_domains:
        body["exclude_domains"] = list(opts.exclude_domains)
    r = await client.post("https://api.tavily.com/search",
                          headers={"Authorization": f"Bearer {key}"}, json=body)
    r.raise_for_status()
    return _hits(r.json().get("results"), "tavily", published_key="published_date"), None


async def serper_news(client, query, limit, key, opts: QueryOpts):
    payload = await _serper_post(client, "news", query, limit, key, opts)
    return _news_hits(
        payload.get("news"), "serper",
        url_keys=("link", "url"),
        snippet_keys=("snippet",),
        published_keys=("date",),
        source_fn=lambda it: it.get("source"),
    ), None


async def firecrawl_news(client, query, limit, key, opts: QueryOpts):
    payload = await _firecrawl_post(client, query, min(limit, 50), key, opts, sources=["news"])
    data = payload.get("data") or {}
    items = data.get("news") if isinstance(data, dict) else []
    return _news_hits(
        items, "firecrawl",
        snippet_keys=("snippet", "description"),
        published_keys=("date",),
    ), None


# ------------------------------------------------------------ video adapters
async def brave_videos(client, query, limit, key, opts: QueryOpts):
    params: dict[str, Any] = {"q": _scoped_query(query, opts), "count": min(limit, 50)}
    freshness = _BRAVE_FRESHNESS.get(opts.time_range)
    if freshness:
        params["freshness"] = freshness
    if opts.safesearch in ("off", "moderate", "strict"):
        params["safesearch"] = opts.safesearch
    r = await client.get("https://api.search.brave.com/res/v1/videos/search",
                         headers={"X-Subscription-Token": key, "Accept": "application/json"},
                         params=params)
    r.raise_for_status()
    out: list[Hit] = []
    for it in r.json().get("results") or []:
        if not isinstance(it, dict):
            continue
        vid = it.get("video") if isinstance(it.get("video"), dict) else {}
        thumb = it.get("thumbnail") if isinstance(it.get("thumbnail"), dict) else {}
        profile = it.get("profile") if isinstance(it.get("profile"), dict) else {}
        h = _video_hit(
            len(out) + 1, "brave",
            title=it.get("title"),
            url=it.get("url"),
            snippet=it.get("description") or it.get("snippet") or "",
            thumb_url=thumb.get("src") or thumb.get("original"),
            published=it.get("page_age") or it.get("age"),
            duration=vid.get("duration") or it.get("duration"),
            channel=vid.get("creator") or vid.get("author") or it.get("creator") or "",
            views=vid.get("views") if "views" in vid else it.get("views"),
            source_name=vid.get("publisher") or profile.get("name") or "",
        )
        if h:
            out.append(h)
    return out, None


async def serper_videos(client, query, limit, key, opts: QueryOpts):
    payload = await _serper_post(client, "videos", query, min(limit, 50), key, opts)
    out: list[Hit] = []
    for it in payload.get("videos") or []:
        if not isinstance(it, dict):
            continue
        h = _video_hit(
            len(out) + 1, "serper",
            title=it.get("title"),
            url=it.get("link") or it.get("url"),
            snippet=it.get("snippet") or "",
            thumb_url=it.get("imageUrl") or it.get("thumbnailUrl"),
            published=it.get("date"),
            duration=it.get("duration"),
            channel=it.get("channel") or "",
            views=it.get("views"),
            source_name=it.get("source") or "",
        )
        if h:
            out.append(h)
    return out, None


@dataclass(frozen=True)
class Spec:
    name: str
    label: str
    env: tuple[str, ...]
    fn: Callable
    tier: str                    # "fast" | "deep"
    blurb: str
    time_range: bool = False
    safesearch: bool = False
    min_interval: float = 0.0    # seconds between calls; some plans cap at 1 rps
    key_optional: bool = False   # endpoint answers without a key (unmetered today)
    image_fn: Callable | None = None
    news_fn: Callable | None = None
    video_fn: Callable | None = None


SPECS: tuple[Spec, ...] = (
    Spec("keenable", "Keenable", ("KEENABLE_API_KEY",), keenable, "fast",
         "agent-first index"),
    Spec("exa", "Exa", ("EXA_API_KEY",), exa, "fast",
         "neural index with page text", time_range=True, news_fn=exa_news),
    # Brave's free AI plan allows 1 request/second; without spacing, a page flip
    # or a retyped query returns HTTP 429 and silently drops the engine.
    Spec("brave", "Brave", ("BRAVE_API_KEY",), brave, "fast",
         "independent crawl, own ranking", time_range=True, safesearch=True,
         min_interval=1.1, image_fn=brave_images, news_fn=brave_news,
         video_fn=brave_videos),
    Spec("valyu", "Valyu", ("VALYU_API_KEY",), valyu, "deep",
         "full page content, reports cost"),
    Spec("tavily", "Tavily", ("TAVILY_API_KEY",), tavily, "fast",
         "search tuned for RAG", time_range=True, news_fn=tavily_news),
    Spec("linkup", "Linkup", ("LINKUP_API_KEY",), linkup, "fast",
         "EU-hosted", time_range=True),
    Spec("serper", "Google (Serper)", ("SERPER_API_KEY",), serper, "fast",
         "Google SERP reseller", time_range=True, safesearch=True,
         image_fn=serper_images, news_fn=serper_news, video_fn=serper_videos),
    # /v2/search answers without a key as of 2026-11-09 (measured ~0.9-1.4s, 5/5 queries);
    # a key raises the quota if they start metering it again
    Spec("firecrawl", "Firecrawl", ("FIRECRAWL_API_KEY",), firecrawl, "fast",
         "crawl-and-extract index", time_range=True, key_optional=True,
         image_fn=firecrawl_images, news_fn=firecrawl_news),
    Spec("parallel", "Parallel", ("PARALLEL_API_KEY",), parallel, "fast",
         "objective-driven search", time_range=True),
    Spec("perplexity", "Perplexity", ("PERPLEXITY_API_KEY",), perplexity, "fast",
         "real-time web index", time_range=True),
)

BY_NAME = {s.name: s for s in SPECS}
# Measured on 26 labelled queries (2026-11-23) with weighted RRF in ranking.py.
# Down-weighting Keenable and Perplexity (0.75) lets both contribute recall and
# consensus without diluting Brave/Serper/Parallel precision — lifting the 5-engine
# set to 0.788 nDCG@10 (0.774 holdout) and 0.756 MRR in ~1.2s mean wall time.
RECOMMENDED = ("keenable", "brave", "serper", "parallel", "perplexity")
RECOMMENDED_NOTE = ("A balanced set for everyday web search—good coverage in about a second. "
                    "Brave + Parallel alone is a faster two-engine setup.")
RECOMMENDED_CAVEAT = ("Perplexity and Keenable add extra coverage quickly alongside Brave, "
                      "Google (Serper), and Parallel. Tavily and Linkup are slower for general "
                      "search, and Firecrawl can rate-limit back-to-back searches.")
DEFAULT_ENGINES = RECOMMENDED


def key_for(spec: Spec, env: dict[str, str]) -> str:
    for name in spec.env:
        if env.get(name):
            return env[name]
    return ""


def available(env: dict[str, str]) -> list[Spec]:
    return [s for s in SPECS if key_for(s, env) or s.key_optional]


def has_configured_keys(env: dict[str, str]) -> bool:
    """Return True when at least one non-optional engine has an API key configured."""
    return any(key_for(s, env) for s in SPECS if not s.key_optional)


_THROTTLE: dict[str, dict[str, Any]] = {}

# Per-engine circuit breaker: avoids repeatedly eating timeouts or hammering a
# depleted/unauthorized key on every search. Scoped by (engine, mode) so an
# images/news endpoint issue cannot lock out web search.
_BREAKER: dict[str, dict[str, Any]] = {}
BREAKER_AUTH_COOLDOWN = 1800.0   # 30m on HTTP 401/402
BREAKER_BURST_COOLDOWN = 900.0   # 15m after 3 consecutive 429/5xx/timeouts
BREAKER_STREAK_LIMIT = 3
BREAKER_STREAK_WINDOW = 300.0


def _breaker_key(name: str, mode: str = "web") -> str:
    return name if mode == "web" else f"{name}:{mode}"


def breaker_status(name: str, now: float | None = None, mode: str = "web") -> dict[str, Any] | None:
    """Return cooldown metadata if engine is currently tripped, else None."""
    state = _BREAKER.get(_breaker_key(name, mode))
    if not state:
        return None
    ref = now if now is not None else time.monotonic()
    until = float(state.get("until", 0.0))
    if ref >= until:
        return None
    return {"remaining_s": max(1, int(until - ref)), "reason": str(state.get("reason", "errors"))}


def breaker_reset(name: str | None = None, mode: str | None = None) -> None:
    if name is None:
        _BREAKER.clear()
    elif mode is not None:
        _BREAKER.pop(_breaker_key(name, mode), None)
    else:
        for k in list(_BREAKER):
            if k == name or k.startswith(name + ":"):
                _BREAKER.pop(k, None)


def _breaker_record_ok(name: str, mode: str = "web") -> None:
    _BREAKER.pop(_breaker_key(name, mode), None)


def _breaker_record_fail(name: str, error: str, status_code: int | None = None,
                         now: float | None = None, mode: str = "web") -> None:
    key = _breaker_key(name, mode)
    ref = now if now is not None else time.monotonic()
    if status_code in (401, 402, 403):
        _BREAKER[key] = {"until": ref + BREAKER_AUTH_COOLDOWN, "reason": error,
                         "streak": BREAKER_STREAK_LIMIT, "last_ts": ref}
        return
    if status_code == 429 or (status_code is not None and status_code >= 500) or error == "timeout":
        prev = _BREAKER.get(key) or {}
        last_ts = float(prev.get("last_ts", 0.0))
        streak = int(prev.get("streak", 0)) + 1 if (ref - last_ts) <= BREAKER_STREAK_WINDOW else 1
        until = ref + BREAKER_BURST_COOLDOWN if streak >= BREAKER_STREAK_LIMIT else 0.0
        _BREAKER[key] = {"until": until, "reason": error, "streak": streak, "last_ts": ref}


def _throttle_state(name: str) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    state = _THROTTLE.get(name)
    if state is None or state.get("loop") is not loop:
        prev_last = float(state.get("last", 0.0)) if state else 0.0
        state = {"lock": asyncio.Lock(), "loop": loop, "last": prev_last}
        _THROTTLE[name] = state
    return state


def try_acquire_interval(name: str, min_interval: float) -> bool:
    """Non-blocking pace check for background features like Brave autosuggest.

    Returns True and claims the slot if `min_interval` has elapsed; returns False
    without sleeping so rapid keystrokes never trigger Brave HTTP 429s.
    """
    if min_interval <= 0:
        return True
    state = _THROTTLE.get(name)
    now = time.monotonic()
    if state is not None:
        if state["lock"].locked() or now < float(state.get("last", 0.0)) + min_interval:
            return False
        state["last"] = now
        return True
    _THROTTLE[name] = {"lock": asyncio.Lock(), "loop": asyncio.get_running_loop(), "last": now}
    return True


async def _respect_interval(name: str, min_interval: float) -> None:
    """Serialize calls to an engine whose plan caps requests per second."""
    if min_interval <= 0:
        return
    state = _throttle_state(name)
    async with state["lock"]:
        wait = float(state["last"]) + min_interval - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        state["last"] = time.monotonic()


async def run_engine(client: httpx.AsyncClient, spec: Spec, query: str, limit: int,
                     env: dict[str, str], timeout: float,
                     opts: QueryOpts, mode: str = "web",
                     bypass_breaker: bool = False) -> EngineResult:
    if mode == "images":
        fn = spec.image_fn
    elif mode == "news":
        fn = spec.news_fn
    elif mode == "videos":
        fn = spec.video_fn
    else:
        fn = spec.fn
    if fn is None:
        return EngineResult(spec.name, ok=True, skipped=True, ms=0)
    key = key_for(spec, env)
    if not key and not spec.key_optional:
        return EngineResult(spec.name, ok=False, error="no key")
    if not bypass_breaker:
        tripped = breaker_status(spec.name, mode=mode)
        if tripped:
            rem = float(tripped["remaining_s"])
            mins = max(1, (int(rem) + 59) // 60)
            return EngineResult(spec.name, ok=False, ms=0, skipped=True, cooldown_s=rem,
                                error=f"cooldown ({mins}m left · {tripped['reason']})")
    t0 = time.perf_counter()
    try:
        async def _paced():
            await _respect_interval(spec.name, spec.min_interval)
            return await fn(client, query, limit, key, opts)

        hits, cost = await asyncio.wait_for(_paced(), timeout=timeout)
        _breaker_record_ok(spec.name, mode=mode)
        return EngineResult(spec.name, ok=True, hits=hits,
                            ms=int((time.perf_counter() - t0) * 1000), cost_usd=cost)
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        err = f"HTTP {code}"
        _breaker_record_fail(spec.name, err, status_code=code, mode=mode)
        st = breaker_status(spec.name, mode=mode)
        return EngineResult(spec.name, ok=False,
                            ms=int((time.perf_counter() - t0) * 1000),
                            error=err,
                            cooldown_s=float(st["remaining_s"]) if st else None)
    except (httpx.TimeoutException, asyncio.TimeoutError):
        _breaker_record_fail(spec.name, "timeout", mode=mode)
        st = breaker_status(spec.name, mode=mode)
        return EngineResult(spec.name, ok=False,
                            ms=int((time.perf_counter() - t0) * 1000),
                            error="timeout",
                            cooldown_s=float(st["remaining_s"]) if st else None)
    except Exception as e:  # noqa: BLE001 - one dead engine must not kill the search
        return EngineResult(spec.name, ok=False,
                            ms=int((time.perf_counter() - t0) * 1000),
                            error=f"{type(e).__name__}")
