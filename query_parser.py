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
_EXCL_TERM_RE = re.compile(r"^-([^\W_][\w.+#-]{1,40})$")
_CLI_FLAG_RE = re.compile(r"^-[a-zA-Z0-9]{1,12}$")
_CLI_COMMANDS = frozenset({
    "apt", "apt-get", "awk", "base64", "bash", "bc", "bzip2", "cat", "chmod",
    "chown", "clang", "cmake", "cp", "crontab", "curl", "cut", "dd", "df",
    "diff", "dig", "dmesg", "dnf", "dpkg", "du", "env", "eza", "fd", "fdisk",
    "ffmpeg", "ffprobe", "file", "find", "g++", "gcc", "gpg", "grep", "gunzip",
    "gzip", "head", "helm", "hexdump", "ip", "iptables", "journalctl", "jq",
    "kill", "kubectl", "less", "ln", "ls", "lsblk", "lscpu", "lsof", "lspci",
    "lsusb", "make", "man", "mkdir", "mktemp", "modprobe", "mount", "mv",
    "mysql", "nc", "ncat", "netstat", "nft", "nice", "nmap", "objdump",
    "openssl", "pacman", "patch", "pgrep", "ping", "pkill", "ps", "psql",
    "readelf", "readlink", "realpath", "rg", "rm", "rpm", "rsync", "scp",
    "screen", "sed", "sh", "shred", "sort", "split", "ss", "ssh", "ssh-keygen",
    "stat", "strace", "su", "sudo", "sysctl", "systemctl", "tail", "tar",
    "tcpdump", "tee", "timeout", "tmux", "touch", "tr", "ufw", "ulimit",
    "umount", "uname", "uniq", "unzip", "watch", "wc", "wget", "xargs", "xxd",
    "xz", "yq", "yum", "zip", "zsh",
})


def _is_cli_flag(token: str, kept_tokens: list[str]) -> bool:
    if not kept_tokens or not _CLI_FLAG_RE.match(token):
        return False
    i = len(kept_tokens) - 1
    while i >= 0 and kept_tokens[i].startswith("-"):
        i -= 1
    if i < 0:
        return False
    return kept_tokens[i].lower() in _CLI_COMMANDS


@dataclass(frozen=True)
class ParsedQuery:
    raw: str
    clean_query: str
    include_domains: tuple[str, ...] = ()
    exclude_domains: tuple[str, ...] = ()
    exact_phrases: tuple[str, ...] = ()
    exclude_terms: tuple[str, ...] = ()
    include_paths: tuple[tuple[str, str], ...] = ()  # (domain, /path-prefix)
    exclude_paths: tuple[tuple[str, str], ...] = ()  # (domain, /path-prefix)
    after: str = ""            # YYYY-MM-DD
    before: str = ""           # YYYY-MM-DD
    verbatim: bool = False

    @property
    def has_operators(self) -> bool:
        return bool(
            self.include_domains or self.exclude_domains
            or self.exact_phrases or self.exclude_terms
            or self.include_paths or self.exclude_paths
            or self.after or self.before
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
            list(self.include_domains),
            list(self.exclude_domains),
            [p.lower() for p in self.exact_phrases],
            [t.lower() for t in self.exclude_terms],
            [list(pair) for pair in self.include_paths],
            [list(pair) for pair in self.exclude_paths],
            self.after,
            self.before,
        ])
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def summary_chips(self) -> list[tuple[str, str]]:
        chips: list[tuple[str, str]] = []
        inc_by_dom: dict[str, list[str]] = {}
        for dom, pref in self.include_paths:
            inc_by_dom.setdefault(dom, []).append(pref)
        for d in self.include_domains:
            prefs = inc_by_dom.get(d)
            if prefs:
                for pref in prefs:
                    chips.append(("site", d + pref))
            else:
                chips.append(("site", d))
        for d in self.exclude_domains:
            chips.append(("-site", d))
        for dom, pref in self.exclude_paths:
            chips.append(("-site", dom + pref))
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
    inc_unscoped: set[str] = set()
    exc: list[str] = []
    exc_paths: list[tuple[str, str]] = []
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
                if path_pref:
                    if (target, path_pref) not in inc_paths:
                        inc_paths.append((target, path_pref))
                else:
                    inc_unscoped.add(target)
                continue
        elif low.startswith("-site:") and len(bare) > 6:
            target, path_pref = _parse_site_target(bare[6:])
            if target:
                if path_pref:
                    if (target, path_pref) not in exc_paths:
                        exc_paths.append((target, path_pref))
                elif target not in exc:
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
            if em and ":" not in em.group(1) and not _is_cli_flag(bare, kept_tokens):
                term = em.group(1)
                if term.lower() not in {t.lower() for t in exc_terms}:
                    exc_terms.append(term)
                continue
        kept_tokens.append(bare)

    if inc_unscoped:
        inc_paths = [(d, p) for d, p in inc_paths if d not in inc_unscoped]
    if exc:
        exc_set = set(exc)
        exc_paths = [(d, p) for d, p in exc_paths if d not in exc_set]

    if after and before and after > before:
        after, before = before, after

    clean = " ".join(kept_tokens).strip()

    return ParsedQuery(
        raw=raw,
        clean_query=clean,
        include_domains=tuple(inc),
        exclude_domains=tuple(exc),
        exact_phrases=tuple(phrases),
        exclude_terms=tuple(exc_terms),
        include_paths=tuple(inc_paths),
        exclude_paths=tuple(exc_paths),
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


def _path_matches(url_path: str, prefix: str) -> bool:
    p = (url_path or "/").lower()
    pref = prefix.lower().rstrip("/")
    if not pref:
        return True
    return p == pref or p.startswith(pref + "/")


def matches_hit(parsed: ParsedQuery | None, host: str, url: str,
                title: str = "", snippet: str = "",
                published: str | None = None,
                *, now: datetime | None = None) -> bool:
    """Enforce parsed site:, -site:, -term, exact phrase, verbatim, and date bounds locally."""
    if parsed is None or not (parsed.has_operators or parsed.verbatim):
        return True
    h = hosts.clean_host(host, url)
    if parsed.include_paths or parsed.exclude_paths:
        try:
            u_path = (urlsplit(url).path or "/").lower() if url else "/"
        except ValueError:
            u_path = "/"
    else:
        u_path = "/"
    if parsed.include_domains or parsed.include_paths:
        path_domains = {dom for dom, _ in parsed.include_paths}
        unscoped_domains = [d for d in parsed.include_domains if d not in path_domains]
        matched_domain = any(_host_matches(h, d) for d in unscoped_domains)
        matched_path = any(
            _host_matches(h, dom) and _path_matches(u_path, pref)
            for dom, pref in parsed.include_paths
        )
        if not (matched_domain or matched_path):
            return False
    if parsed.exclude_domains and any(_host_matches(h, d) for d in parsed.exclude_domains):
        return False
    if parsed.exclude_paths and any(
        _host_matches(h, dom) and _path_matches(u_path, pref)
        for dom, pref in parsed.exclude_paths
    ):
        return False
    if parsed.exact_phrases:
        haystack = " ".join(f"{title} {snippet} {url}".lower().split())
        for phrase in parsed.exact_phrases:
            if phrase.lower() not in haystack:
                return False
    if parsed.verbatim:
        needle = " ".join(parsed.clean_query.replace('"', " ").split()).lower()
        if needle and not any(
            needle in " ".join(field.lower().split())
            for field in (title, snippet, url)
            if field
        ):
            return False
    if parsed.exclude_terms:
        text_hay = " ".join(f"{title} {snippet}".lower().split())
        for term in parsed.exclude_terms:
            if re.search(r"(?<!\w)" + re.escape(term.lower()) + r"(?!\w)", text_hay):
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
