"""Normalized search operators: site:, -site:, after:, before:, and "exact phrases".

SERP engines (Brave, Serper) parse site: syntax in the query string, while agentic
APIs (Exa, Tavily, Linkup, Parallel, Perplexity) expose native JSON domain/date
filters and often ignore inline operators. Parsing once lets Trivet:
  1. Pass native domain/date parameters to APIs that support them.
  2. Emit clean site:/-site: clauses for query-string engines.
  3. Enforce exclusions, site restrictions, exact phrases, and date bounds locally
     during ranking so no single vendor can silently violate a filter.
"""
from __future__ import annotations

import calendar
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import domains
import hosts
import providers

_TLD_SUFFIX_RE = re.compile(r"^\.[a-z]{2,15}(?:\.[a-z]{2,10})?$")
_DATE_RE = re.compile(r"^(\d{4})(?:-(\d{1,2})(?:-(\d{1,2}))?)?$")
# Tokenize keeping double-quoted phrases (and negated -"phrases") intact.
_TOKEN_RE = re.compile(r'(-?)"([^"\n]+)"|(\S+)')
_EXCL_TERM_RE = re.compile(r"^-([a-zA-Z0-9][a-zA-Z0-9._+#-]{1,40})$")
_QUOTE_TRANS = str.maketrans({
    "\u2018": "'",
    "\u2019": "'",
    "\u201a": "'",
    "\u201b": "'",
    "\u02bc": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u201e": '"',
    "\u201f": '"',
})


def _normalize_text(text: str) -> str:
    """Normalize typographic quotes, curly apostrophes, case, and whitespace."""
    if not text:
        return ""
    return " ".join(text.translate(_QUOTE_TRANS).lower().split())


def _boundary_match(needle: str, field: str) -> bool:
    """Match normalized needle in normalized field with alphanumeric word boundaries."""
    if not needle or not field:
        return False
    return bool(re.search(r"(?<![^\W_])" + re.escape(needle) + r"(?![^\W_])", field))


def _is_operator_token(bare: str) -> bool:
    low = bare.lower()
    if (
        (low.startswith("site:") and len(bare) > 5)
        or (low.startswith("-site:") and len(bare) > 6)
        or (low.startswith("after:") and len(bare) > 6)
        or (low.startswith("before:") and len(bare) > 7)
    ):
        return True
    em = _EXCL_TERM_RE.match(bare)
    return bool(em and ":" not in em.group(1))


@dataclass(frozen=True)
class ParsedQuery:
    raw: str
    clean_query: str
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    exact_phrases: tuple[str, ...] = ()
    exclude_terms: tuple[str, ...] = ()
    include_paths: tuple[tuple[str, str], ...] = ()  # (domain, /path-prefix)
    after: str = ""            # YYYY-MM-DD
    before: str = ""           # YYYY-MM-DD
    verbatim: bool = False

    @property
    def has_operators(self) -> bool:
        return bool(
            self.include_domains or self.exclude_domains
            or self.exact_phrases or self.exclude_terms
            or self.include_paths or self.after or self.before
            or self.verbatim
        )

    def provider_include(self) -> tuple[str, ...]:
        return tuple(d for d in self.include_domains if not d.startswith("."))

    def provider_exclude(self) -> tuple[str, ...]:
        return tuple(d for d in self.exclude_domains if not d.startswith("."))

    def derived_time_range(self, now: datetime | None = None) -> str:
        """Map an explicit after: date to the tightest coarse time_range for engines without date bounds."""
        if not self.after:
            return ""
        try:
            dt = datetime.fromisoformat(self.after).replace(tzinfo=timezone.utc)
        except ValueError:
            return ""
        ref = now or datetime.now(timezone.utc)
        age_days = (ref - dt).total_seconds() / 86400.0
        if age_days <= 1.5:
            return "day"
        if age_days <= 8.0:
            return "week"
        if age_days <= 32.0:
            return "month"
        if age_days <= 370.0:
            return "year"
        return "any"

    def cache_signature(self) -> str:
        if not self.has_operators:
            return ""
        raw = json.dumps([
            sorted({d.lower() for d in self.include_domains}),
            sorted({d.lower() for d in self.exclude_domains}),
            sorted({_normalize_text(p) for p in self.exact_phrases}),
            sorted({_normalize_text(t) for t in self.exclude_terms}),
            sorted([list(pair) for pair in {(d.lower(), p.lower()) for d, p in self.include_paths}]),
            self.after,
            self.before,
            bool(self.verbatim),
        ])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def summary_chips(self) -> list[tuple[str, str]]:
        chips: list[tuple[str, str]] = []
        path_map = dict(self.include_paths)
        for d in self.include_domains:
            chips.append(("site", d + path_map.get(d, "")))
        for d in self.exclude_domains:
            chips.append(("-site", d))
        for p in self.exact_phrases:
            chips.append(("exact", f'"{p}"'))
        for t in self.exclude_terms:
            chips.append(("exclude", f'"{t}"' if " " in t else t))
        if self.after:
            chips.append(("after", self.after))
        if self.before:
            chips.append(("before", self.before))
        return chips


def _parse_site_target(val: str) -> tuple[str, str]:
    """Return (domain_or_tld, optional_path_prefix)."""
    low = (val or "").strip().lower()
    if not low:
        return "", ""
    if _TLD_SUFFIX_RE.match(low):
        return low, ""
    path = ""
    raw_for_url = low if "://" in low else "https://" + low
    try:
        parts = urlsplit(raw_for_url)
        if parts.path and parts.path not in ("/", "/*"):
            path = parts.path.rstrip("*")
            if not path.startswith("/"):
                path = "/" + path
    except ValueError:
        path = ""
    dom = domains.normalize_domain(low)
    return dom, (path if dom else "")


def _parse_date(raw: str, *, end_of_period: bool = False) -> str:
    m = _DATE_RE.match((raw or "").strip())
    if not m:
        return ""
    year = int(m.group(1))
    if not (1990 <= year <= 2100):
        return ""
    month = int(m.group(2)) if m.group(2) else (12 if end_of_period else 1)
    if not (1 <= month <= 12):
        return ""
    max_day = calendar.monthrange(year, month)[1]
    day = int(m.group(3)) if m.group(3) else (max_day if end_of_period else 1)
    if not (1 <= day <= max_day):
        return ""
    return f"{year:04d}-{month:02d}-{day:02d}"


def parse(raw_query: str, *, verbatim: bool = False) -> ParsedQuery:
    """Parse site:, -site:, after:, before:, -term, and quoted exact phrases out of a query."""
    raw = (raw_query or "").strip()
    if not raw:
        return ParsedQuery(raw="", clean_query="", verbatim=verbatim)

    inc: list[str] = []
    inc_paths: list[tuple[str, str]] = []
    exc: list[str] = []
    phrases: list[str] = []
    exc_terms: list[str] = []
    after = ""
    before = ""
    kept_tokens: list[str] = []

    for m in _TOKEN_RE.finditer(raw):
        neg_q, quoted, bare = m.group(1), m.group(2), m.group(3)
        if quoted is not None:
            phrase = " ".join(quoted.split())
            if neg_q == "-":
                if len(phrase) >= 2 and phrase.lower() not in {t.lower() for t in exc_terms}:
                    exc_terms.append(phrase)
                continue
            if len(phrase) >= 2 and phrase.lower() not in {p.lower() for p in phrases}:
                phrases.append(phrase)
            kept_tokens.append(f'"{phrase}"')
            continue

        low = bare.lower()
        if low.startswith("site:") and len(bare) > 5:
            target, path_pref = _parse_site_target(bare[5:])
            if target:
                if target not in inc:
                    inc.append(target)
                if path_pref and (target, path_pref) not in inc_paths:
                    inc_paths.append((target, path_pref))
                continue
        elif low.startswith("-site:") and len(bare) > 6:
            target, _ = _parse_site_target(bare[6:])
            if target:
                if target not in exc:
                    exc.append(target)
                continue
        elif low.startswith("after:") and len(bare) > 6:
            dt = _parse_date(bare[6:], end_of_period=False)
            if dt:
                after = dt
                continue
        elif low.startswith("before:") and len(bare) > 7:
            dt = _parse_date(bare[7:], end_of_period=True)
            if dt:
                before = dt
                continue
        else:
            em = _EXCL_TERM_RE.match(bare)
            if em and ":" not in em.group(1):
                term = em.group(1)
                if term.lower() not in {t.lower() for t in exc_terms}:
                    exc_terms.append(term)
                continue
        kept_tokens.append(bare)

    if after and before and after > before:
        after, before = before, after

    clean = " ".join(kept_tokens).strip()
    if not clean:
        # e.g. user searched only "site:archlinux.org"
        clean = raw

    return ParsedQuery(
        raw=raw,
        clean_query=clean,
        include_domains=tuple(inc),
        exclude_domains=tuple(exc),
        exact_phrases=tuple(phrases),
        exclude_terms=tuple(exc_terms),
        include_paths=tuple(inc_paths),
        after=after,
        before=before,
        verbatim=verbatim,
    )


def _host_matches(host: str, target: str) -> bool:
    if not host or not target:
        return False
    if target.startswith("."):
        return host.endswith(target)
    return host == target or host.endswith("." + target)


def matches_hit(parsed: ParsedQuery | None, host: str, url: str,
                title: str = "", snippet: str = "",
                published: str | None = None,
                *, now: datetime | None = None) -> bool:
    """Enforce parsed site:, -site:, -term, exact phrase, verbatim, and date bounds locally."""
    if parsed is None or not (parsed.has_operators or parsed.verbatim):
        return True
    h = hosts.clean_host(host, url)
    if parsed.include_domains and not any(_host_matches(h, d) for d in parsed.include_domains):
        return False
    if parsed.include_paths and url:
        try:
            u_path = (urlsplit(url).path or "/").lower()
        except ValueError:
            u_path = "/"
        for dom, pref in parsed.include_paths:
            if _host_matches(h, dom) and not u_path.startswith(pref.lower()):
                return False
    if parsed.exclude_domains and any(_host_matches(h, d) for d in parsed.exclude_domains):
        return False
    norm_fields: list[str] | None = None
    if parsed.exact_phrases or parsed.verbatim:
        norm_fields = [_normalize_text(f) for f in (title, snippet, url) if f]
    if parsed.exact_phrases:
        for phrase in parsed.exact_phrases:
            norm_phrase = _normalize_text(phrase)
            if norm_phrase and not any(_boundary_match(norm_phrase, f) for f in norm_fields):
                return False
    if parsed.verbatim:
        for m in _TOKEN_RE.finditer(parsed.clean_query or ""):
            neg_q, quoted, bare = m.group(1), m.group(2), m.group(3)
            if quoted is not None:
                if neg_q == "-":
                    continue
                norm_phrase = _normalize_text(quoted)
                if norm_phrase and not any(_boundary_match(norm_phrase, f) for f in norm_fields):
                    return False
                continue
            if bare and _is_operator_token(bare):
                continue
            norm_tok = _normalize_text(bare or "")
            if norm_tok and not any(_boundary_match(norm_tok, f) for f in norm_fields):
                return False
    if parsed.exclude_terms:
        text_fields = [_normalize_text(f) for f in (title, snippet) if f]
        for term in parsed.exclude_terms:
            norm_term = _normalize_text(term)
            if norm_term and any(_boundary_match(norm_term, f) for f in text_fields):
                return False
    if (parsed.after or parsed.before) and published:
        ref = now or datetime.now(timezone.utc)
        age_h = providers.parse_age_hours(published, now=ref.timestamp())
        if age_h is not None:
            pub_dt = datetime.fromtimestamp(ref.timestamp() - age_h * 3600.0, tz=timezone.utc)
            pub_day = pub_dt.strftime("%Y-%m-%d")
            if parsed.after and pub_day < parsed.after:
                return False
            if parsed.before and pub_day > parsed.before:
                return False
    return True
