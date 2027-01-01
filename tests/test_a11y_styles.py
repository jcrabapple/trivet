"""Regression tests for WCAG 2.2 muted contrast tokens and default link underlines."""
from __future__ import annotations

import re

import render


def _extract_block(css: str, selector: str) -> str:
    pattern = re.compile(re.escape(selector) + r"\s*\{([^}]*)\}")
    m = pattern.search(css)
    assert m is not None, f"CSS block not found for {selector!r}"
    return m.group(1)


def test_muted_tokens_meet_contrast_targets():
    root = _extract_block(render.CSS, ":root")
    assert "--muted:#59606d" in root

    dark_attr = _extract_block(render.CSS, 'html[data-theme="dark"]')
    assert "--muted:#9aa3b2" in dark_attr

    dark_media = _extract_block(render.CSS, 'html:not([data-theme="light"])')
    assert "--muted:#9aa3b2" in dark_media


def test_base_links_underlined_by_default():
    base_a = _extract_block(render.CSS, "\na")
    assert "text-decoration:underline" in base_a
    assert "text-underline-offset:2px" in base_a


def test_non_prose_links_suppress_default_underline():
    for selector in (
        "header.top .nav a",
        ".tabs a",
        ".filters a",
        ".brand",
        ".more",
        ".ifull",
        ".pages a",
        "footer a",
        ".diaglinks a",
        "article.res h2 a",
        ".ititle",
        ".qcite a",
    ):
        block = _extract_block(render.CSS, selector)
        assert "text-decoration:none" in block, f"{selector} should suppress rest underline"


def test_no_opacity_dimming_on_muted_callout_and_card_text():
    prefs_html = render.preferences([], set(), theme="light", ss="moderate", per=10)
    assert ".reco .caveat{display:block;margin-top:4px;font-size:11.5px}" in prefs_html
    assert ".reco .caveat{" in prefs_html
    assert "opacity:" not in _extract_block(prefs_html, ".reco .caveat")

    stats_html = render.stats_page([], hours=24, theme="light")
    assert "opacity:" not in _extract_block(stats_html, ".timings .skip")

    caps_html = render.capsules_page([], None, csrf="tok", theme="light")
    assert "opacity:" not in _extract_block(caps_html, ".ccard.is-off")
