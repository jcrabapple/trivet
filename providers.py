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
    include_paths: tuple[tuple[str, str], ...] = ()  # (domain, /path-prefix)
    user_exclude_count: int | None = None            # leading exclude_domains from explicit user -site:


_SCOPED_QUERY_LIMIT = 450
_HAS_SITE_OP_RE = re.compile(r"(?<![a-z0-9_-])site:", re.IGNORECASE)
_HAS_AFTER_OP_RE = re.compile(r"(?<![a-z0-9_-])after:", re.IGNORECASE)
_HAS_BEFORE_OP_RE = re.compile(r"(?<![a-z0-9_-])before:", re.IGNORECASE)


def _has_token(text: str, token: str) -> bool:
    """Return True if *token* appears as a standalone search clause in *text*."""
    if not text or not token:
        return False
    return bool(re.search(
        r"(?<![a-z0-9_])" + re.escape(token.lower()) + r"(?=$|[\s)])",
        text.lower(),
    ))


def _trim_base(text: str, max_len: int = _SCOPED_QUERY_LIMIT) -> str:
    """Trim an oversized base query on whole-token boundaries without unbalanced parens."""
    if len(text) <= max_len:
        return text
    tokens = text.split()
    kept: list[str] = []
    for tok in tokens:
        cand = " ".join(kept + [tok])
        if len(cand) <= max_len:
            kept.append(tok)
        else:
            break
    while kept:
        joined = " ".join(kept)
        if joined.count("(") == joined.count(")"):
            return joined
        kept.pop()
    return text[:max_len]


def _format_site_clause(targets: list[str]) -> str:
    if len(targets) == 1:
        return f"site:{targets[0]}"
    return "(" + " OR ".join(f"site:{t}" for t in targets) + ")"


def _native_domains(domains: tuple[str, ...]) -> list[str]:
    """Concrete hostnames safe for native JSON domain arrays (excluding .tld wildcards)."""
    return [d for d in domains if d and not d.startswith(".") and not d.endswith(".")]


def _tld_wildcards(domains: tuple[str, ...]) -> list[str]:
    """Dot-prefixed TLD wildcards (e.g. .edu, .gov) that native JSON arrays reject."""
    return [d for d in domains if d and d.startswith(".") and not d.endswith(".")]


def _perplexity_date(iso_day: str) -> str:
    """Convert YYYY-MM-DD to MM/DD/YYYY for Perplexity's date filter fields."""
    parts = (iso_day or "").strip().split("-")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return ""
    year, month, day = parts
    return f"{int(month):02d}/{int(day):02d}/{int(year):04d}"


def _native_query(query: str, opts: QueryOpts, *, max_len: int = _SCOPED_QUERY_LIMIT) -> str:
    """Append compact query-string clauses for filters unsupported by native JSON fields."""
    current = _trim_base(query, max_len)
    if not (opts.exclude_terms or opts.include_domains or opts.exclude_domains):
        return current
    inc_tlds = _tld_wildcards(opts.include_domains)
    if inc_tlds and not _HAS_SITE_OP_RE.search(current):
        fitted: list[str] = []
        for tld in inc_tlds:
            cand = _format_site_clause(fitted + [tld])
            if len(current) + 1 + len(cand) <= max_len:
                fitted.append(tld)
            else:
                break
        if fitted:
            current = f"{current} {_format_site_clause(fitted)}"
    seen: set[str] = set()
    for tld in _tld_wildcards(opts.exclude_domains):
        tok = f"-site:{tld}"
        low_tok = tok.lower()
        if low_tok in seen or _has_token(current, tok):
            continue
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
            seen.add(low_tok)
    for term in opts.exclude_terms[:6]:
        tok = f'-"{term}"' if " " in term else f"-{term}"
        low_tok = tok.lower()
        if low_tok in seen or _has_token(current, tok):
            continue
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
            seen.add(low_tok)
    return current


def _indie_query(query: str, opts: QueryOpts) -> str:
    """Nudge keyword/RAG engines toward personal blogs and essays in Indie Web mode."""
    if not opts.indie_web:
        return query
    low = query.lower()
    if _HAS_SITE_OP_RE.search(query) or any(tok in low for tok in ("blog", "essay", "notes", "personal")):
        return query
    return f"{query} (blog OR essay OR notes)"


def _scoped_query(query: str, opts: QueryOpts, max_sites: int = 8) -> str:
    """Pack compact site:/-site:/-term/date clauses in strict priority order within 450 chars."""
    max_len = _SCOPED_QUERY_LIMIT
    base = _indie_query(query, opts)
    if len(base) > max_len and base != query:
        base = query
    current = _trim_base(base, max_len)

    # Priority 1: include_paths and include_domains (path-scoped targets first).
    if (opts.include_paths or opts.include_domains) and not _HAS_SITE_OP_RE.search(current):
        site_targets: list[str] = []
        seen_targets: set[str] = set()
        path_covered_domains: set[str] = set()
        for dom, raw_path in opts.include_paths:
            if not dom or dom.endswith("."):
                continue
            path = raw_path if not raw_path or raw_path.startswith("/") else f"/{raw_path}"
            target = f"{dom}{path}"
            key = target.lower()
            if key not in seen_targets:
                site_targets.append(target)
                seen_targets.add(key)
            path_covered_domains.add(dom.lower())
        for dom in opts.include_domains:
            if not dom or dom.endswith(".") or dom.lower() in path_covered_domains:
                continue
            key = dom.lower()
            if key not in seen_targets:
                site_targets.append(dom)
                seen_targets.add(key)
        site_targets = site_targets[:max_sites]
        if site_targets:
            fitted: list[str] = []
            for target in site_targets:
                cand_clause = _format_site_clause(fitted + [target])
                if len(current) + 1 + len(cand_clause) <= max_len:
                    fitted.append(target)
                else:
                    break
            if fitted:
                current = f"{current} {_format_site_clause(fitted)}"

    # Priority 2: explicit date bounds.
    if opts.after_date and not _HAS_AFTER_OP_RE.search(current):
        tok = f"after:{opts.after_date}"
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
    if opts.before_date and not _HAS_BEFORE_OP_RE.search(current):
        tok = f"before:{opts.before_date}"
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"

    # Split exclusions into user -site: rules (high priority) and capsule defaults (lowest).
    if opts.user_exclude_count is None:
        user_excs = opts.exclude_domains
        cap_excs: tuple[str, ...] = ()
    else:
        split_at = max(0, opts.user_exclude_count)
        user_excs = opts.exclude_domains[:split_at]
        cap_excs = opts.exclude_domains[split_at:]

    seen_clauses: set[str] = set()
    added_site_excs = 0
    cap_exc_limit = 6 if opts.indie_web else 4

    # Priority 3: user exclusions.
    user_exc_limit = max(cap_exc_limit, len(user_excs))
    for dom in user_excs[:user_exc_limit]:
        if not dom or dom.endswith("."):
            continue
        tok = f"-site:{dom}"
        low_tok = tok.lower()
        if low_tok in seen_clauses or _has_token(current, tok):
            continue
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
            seen_clauses.add(low_tok)
            added_site_excs += 1

    # Priority 4: negative terms.
    for term in opts.exclude_terms[:6]:
        tok = f'-"{term}"' if " " in term else f"-{term}"
        low_tok = tok.lower()
        if low_tok in seen_clauses or _has_token(current, tok):
            continue
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
            seen_clauses.add(low_tok)

    # Priority 5: capsule exclusions (fill remaining cap and character budget).
    remaining_cap = max(0, cap_exc_limit - added_site_excs)
    for dom in cap_excs:
        if remaining_cap <= 0:
            break
        if not dom or dom.endswith("."):
            continue
        tok = f"-site:{dom}"
        low_tok = tok.lower()
        if low_tok in seen_clauses or _has_token(current, tok):
            continue
        if len(current) + 1 + len(tok) <= max_len:
            current = f"{current} {tok}"
            seen_clauses.add(low_tok)
            added_site_excs += 1
            remaining_cap -= 1

    return current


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
    r"^(\d+)\s*(second|sec|minute|min|hour|hr|day|week|wk|month|mo|year|yr)s?\s+ago$",
    re.IGNORECASE,
)
_REL_UNIT_HOURS = {
    "second": 1 / 3600, "sec": 1 / 3600,
    "minute": 1 / 60, "min": 1 / 60,
    "hour": 1.0, "hr": 1.0,
    "day": 24.0,
    "week": 168.0, "wk": 168.0,
    "month": 730.0, "mo": 730.0,
    "year": 8760.0, "yr": 8760.0,
}


def parse_age_hours(raw: str | None, now: float | None = None) -> float | None:
    """Parse ISO, RFC-2822, calendar, or relative date strings into hours old."""
    if not raw:
        return None
    text = " ".join(str(raw).strip().split())
    if not text:
        return None
    low = text.lower()
    if low == "just now":
        return 0.05
    if low == "yesterday":
        return 24.0
    m = _REL_AGE_RE.match(low)
    if m:
        return float(m.group(1)) * _REL_UNIT_HOURS[m.group(2)]

    ref = now if now is not None else time.time()
    dt: datetime | None = None
    # ISO 8601 (with Z, offset, or naive UTC such as Brave's page_age)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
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
    return max(0.0, (ref - dt.timestamp()) / 3600.0)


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
          published_key=None) -> list[Hit]:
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
        out.append(Hit(
            title=title,
            url=url,
            snippet=snippet,
            engine=engine,
            rank=i,
            score=float(raw_score) if raw_score is not None else None,
            published=it.get(published_key) if published_key else None,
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
    return _hits(r.json().get("results"), "keenable"), None


async def exa(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "query": _native_query(query, opts), "numResults": limit, "type": "auto",
        "contents": {"text": {"maxCharacters": 500}},
    }
    if opts.indie_web:
        body["category"] = "personal site"
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["startPublishedDate"] = since
    if opts.before_date:
        body["endPublishedDate"] = f"{opts.before_date}T23:59:59Z"
    inc = _native_domains(opts.include_domains)
    if inc:
        body["includeDomains"] = inc
    exc = _native_domains(opts.exclude_domains)
    if exc:
        body["excludeDomains"] = exc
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
    body: dict[str, Any] = {
        "query": _native_query(query, opts), "max_results": limit, "search_depth": "basic",
    }
    if opts.after_date or opts.before_date:
        if opts.after_date:
            body["start_date"] = opts.after_date
        if opts.before_date:
            body["end_date"] = opts.before_date
    else:
        days = _TIME_RANGE_DAYS.get(opts.time_range)
        if days:
            body["days"] = days
    inc = _native_domains(opts.include_domains)
    if inc:
        body["include_domains"] = inc
    exc = _native_domains(opts.exclude_domains)
    if exc:
        body["exclude_domains"] = exc
    r = await client.post("https://api.tavily.com/search",
                          headers={"Authorization": f"Bearer {key}"}, json=body)
    r.raise_for_status()
    return _hits(r.json().get("results"), "tavily", published_key="published_date"), None


async def linkup(client, query, limit, key, opts: QueryOpts):
    body: dict[str, Any] = {
        "q": _native_query(query, opts), "depth": "standard", "outputType": "searchResults",
    }
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["fromDate"] = since
    if opts.before_date:
        body["toDate"] = f"{opts.before_date}T23:59:59Z"
    inc = _native_domains(opts.include_domains)
    if inc:
        body["includeDomains"] = inc
    exc = _native_domains(opts.exclude_domains)
    if exc:
        body["excludeDomains"] = exc
    r = await client.post("https://api.linkup.so/v1/search",
                          headers={"Authorization": f"Bearer {key}"}, json=body)
    r.raise_for_status()
    data = r.json()
    return _hits(data.get("results") if isinstance(data, dict) else data, "linkup"), None


async def parallel(client, query, limit, key, opts: QueryOpts):
    adv: dict[str, Any] = {"max_results": min(limit, 20)}
    policy: dict[str, Any] = {}
    after = opts.after_date or _since_date(opts.time_range)
    if after:
        policy["after_date"] = after
    if opts.before_date:
        policy["before_date"] = opts.before_date
    inc = _native_domains(opts.include_domains)[:10]
    if inc:
        policy["include_domains"] = inc
    exc = _native_domains(opts.exclude_domains)[:10]
    if exc:
        policy["exclude_domains"] = exc
    if policy:
        adv["source_policy"] = policy
    scoped_q = _native_query(query, opts)
    objective = (
        f"Find personal blog posts, independent websites, and human essays about {scoped_q}. "
        "Prefer independent authors over mainstream news, encyclopedias, and corporate sites."
        if opts.indie_web else scoped_q
    )
    queries = (
        [f"{scoped_q} blog", f"{scoped_q} personal site OR essay OR notes"]
        if opts.indie_web else [scoped_q]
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
        "query": _native_query(_indie_query(query, opts), opts),
        "max_results": min(limit, 20),
        "search_type": "web",
    }
    if opts.after_date or opts.before_date:
        after_str = _perplexity_date(opts.after_date)
        before_str = _perplexity_date(opts.before_date)
        if after_str:
            body["search_after_date_filter"] = after_str
        if before_str:
            body["search_before_date_filter"] = before_str
    elif opts.time_range in ("day", "week", "month", "year"):
        body["search_recency_filter"] = opts.time_range
    dom_filter = (
        _native_domains(opts.include_domains)
        + [f"-{d}" for d in _native_domains(opts.exclude_domains)]
    )[:20]
    if dom_filter:
        body["search_domain_filter"] = dom_filter
    r = await client.post(
        "https://api.perplexity.ai/search",
        headers={"Authorization": f"Bearer {key}"},
        json=body,
    )
    r.raise_for_status()
    return _hits(r.json().get("results"), "perplexity", published_key="date"), None


async def serper(client, query, limit, key, opts: QueryOpts):
    payload = await _serper_post(client, "search", query, limit, key, opts)
    return _hits(payload.get("organic"), "serper"), None


async def firecrawl(client, query, limit, key, opts: QueryOpts):
    payload = await _firecrawl_post(client, query, limit, key, opts)
    data = payload.get("data") or []
    if isinstance(data, dict):
        data = data.get("web") or []
    return _hits(data, "firecrawl"), None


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
        "query": _native_query(query, opts), "category": "news", "numResults": limit, "type": "auto",
        "contents": {"highlights": {"numSentences": 2, "highlightsPerUrl": 1}},
    }
    since = f"{opts.after_date}T00:00:00Z" if opts.after_date else _since_iso(opts.time_range)
    if since:
        body["startPublishedDate"] = since
    if opts.before_date:
        body["endPublishedDate"] = f"{opts.before_date}T23:59:59Z"
    inc = _native_domains(opts.include_domains)
    if inc:
        body["includeDomains"] = inc
    exc = _native_domains(opts.exclude_domains)
    if exc:
        body["excludeDomains"] = exc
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
        "query": _native_query(query, opts), "topic": "news", "max_results": limit, "search_depth": "basic",
    }
    if opts.after_date or opts.before_date:
        if opts.after_date:
            body["start_date"] = opts.after_date
        if opts.before_date:
            body["end_date"] = opts.before_date
    else:
        days = _TIME_RANGE_DAYS.get(opts.time_range)
        if days:
            body["days"] = days
    inc = _native_domains(opts.include_domains)
    if inc:
        body["include_domains"] = inc
    exc = _native_domains(opts.exclude_domains)
    if exc:
        body["exclude_domains"] = exc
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
