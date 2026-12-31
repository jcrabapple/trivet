"""Unit tests for shared host/URL normalization in hosts.py and its callers."""
from __future__ import annotations

import ast
import importlib
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hosts


def test_hosts_module_has_zero_local_imports():
    tree = ast.parse((ROOT / "hosts.py").read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert set(imported) == {"__future__", "urllib.parse"}


def test_strip_www_default_and_preserve_two_label():
    assert hosts.strip_www("www.example.com") == "example.com"
    assert hosts.strip_www("www.sub.example.com") == "sub.example.com"
    assert hosts.strip_www("www.com") == "com"
    assert hosts.strip_www("example.com") == "example.com"
    assert hosts.strip_www("") == ""

    assert hosts.strip_www("www.com", preserve_two_label=True) == "www.com"
    assert hosts.strip_www("www.example.com", preserve_two_label=True) == "example.com"
    assert hosts.strip_www("www.sub.example.com", preserve_two_label=True) == "sub.example.com"
    assert hosts.strip_www("example.com", preserve_two_label=True) == "example.com"


def test_normalize_host_edge_cases():
    assert hosts.normalize_host("  WWW.Example.COM.:443  ") == "example.com"
    assert hosts.normalize_host("user:pass@WWW.Example.COM:8080.") == "example.com"
    assert hosts.normalize_host("example.com...") == "example.com"
    assert hosts.normalize_host("") == ""
    assert hosts.normalize_host(None) == ""  # type: ignore[arg-type]

    # IPv6 literals and strip_port behavior
    assert hosts.normalize_host("2001:DB8::1", strip_port=False) == "2001:db8::1"
    assert hosts.normalize_host("::1", strip_port=False) == "::1"
    assert hosts.normalize_host("2001:DB8::1") == "2001:db8::1"
    assert hosts.normalize_host("[2001:DB8::1]:8443") == "2001:db8::1"
    assert hosts.normalize_host("user:pass@[::1]:8080") == "::1"
    assert hosts.normalize_host("Example.COM:8080", strip_port=False) == "example.com:8080"


def test_host_of_edge_cases():
    assert hosts.host_of("https://WWW.Example.COM:443/path?q=1") == "example.com"
    assert hosts.host_of("  https://user:pass@www.example.com.:8080/a  ") == "example.com"
    assert hosts.host_of("https://[2001:db8::1]:8443/page") == "2001:db8::1"
    assert hosts.host_of("http://[::1]/") == "::1"
    assert hosts.host_of("http://bad[host/") == ""
    assert hosts.host_of("not-a-url") == ""
    assert hosts.host_of("") == ""
    assert hosts.host_of(None) == ""  # type: ignore[arg-type]


def test_clean_host_direct_and_url_fallback():
    assert hosts.clean_host("  user@WWW.Example.COM:443. ", "https://other.example/") == "example.com"
    assert hosts.clean_host("", "https://WWW.Example.COM:8080/path") == "example.com"
    assert hosts.clean_host("   ", "https://user:pass@www.example.com./path") == "example.com"
    assert hosts.clean_host("", "http://bad[host/") == ""
    assert hosts.clean_host("", "") == ""


def test_public_exports_and_removed_helpers():
    import capsules
    import domains
    import merge
    import query_parser
    import ranking
    import reputation

    # Public host_of exports preserved with identical signatures and behavior
    assert list(inspect.signature(merge.host_of).parameters) == ["url"]
    assert list(inspect.signature(ranking.host_of).parameters) == ["url"]
    sample_url = "  https://user:pass@WWW.Example.COM.:8443/test  "
    assert merge.host_of(sample_url) == "example.com"
    assert ranking.host_of(sample_url) == "example.com"

    # IPv6 preservation in ranking.grouping_domain and merge.canonical_url
    assert ranking.grouping_domain("2001:DB8::1") == "2001:db8::1"
    assert ranking.grouping_domain("::1") == "::1"
    assert merge.canonical_url("https://[2001:DB8::1]:8443/a/") == "https://[2001:db8::1]:8443/a"

    # domains.normalize_domain preserves www.com while match_rule normalizes unconditionally
    assert domains.normalize_domain("www.com") == "www.com"
    assert domains.match_rule("user@WWW.Example.COM:443.", {"example.com": "raise"}) == ("example.com", "raise")

    # Deleted private helpers have no dangling definitions
    assert not hasattr(capsules, "_clean_host")
    assert not hasattr(query_parser, "_clean_host")
    assert not hasattr(reputation, "_norm_host_str")


def test_bangs_custom_domain_alignment_and_malformed_template(tmp_path, monkeypatch):
    monkeypatch.setenv("TRIVET_DB", str(tmp_path / "bangs_test.db"))
    for mod in ("db", "bangs"):
        sys.modules.pop(mod, None)
    bangs = importlib.import_module("bangs")

    saved = bangs.save_custom(
        "ex",
        "Example",
        "https://user:pass@WWW.Example.COM.:8443/search?q={{{s}}}",
    )
    listed = bangs.list_custom()
    assert len(listed) == 1
    assert saved["domain"] == "example.com"
    assert listed[0]["domain"] == "example.com"

    # Malformed stored template in SQLite must not raise ValueError in list_custom
    with bangs._conn() as conn:
        conn.execute(
            "INSERT INTO custom_bangs (trigger, name, template, updated_at) VALUES (?, ?, ?, ?)",
            ("bad", "Broken", "http://bad[host/{{{s}}}", 1.0),
        )
    by_trigger = {item["trigger"]: item for item in bangs.list_custom()}
    assert by_trigger["bad"]["domain"] == ""
    assert by_trigger["ex"]["domain"] == "example.com"
