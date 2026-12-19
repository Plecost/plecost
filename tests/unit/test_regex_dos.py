"""Hostile bodies must not make HTML regexes backtrack quadratically."""
from __future__ import annotations

import time

import pytest

from plecost.modules import content_analysis, magecart, misconfigs
from plecost.modules.fingerprint import _META_RE, _META_TAG_RE

TWO_MB = 2_000_000


def _timed(fn, *args):
    t = time.perf_counter()
    fn(*args)
    return time.perf_counter() - t


def test_meta_generator_pattern_is_linear_on_repeated_meta():
    body = "<meta" * (TWO_MB // 5)
    assert _timed(lambda: [_META_RE.search(t.group(0)) for t in _META_TAG_RE.finditer(body)]) < 1


def test_meta_generator_still_matches():
    html = '<html><meta charset="x"><meta name="generator" content="WordPress 6.5.2" /></html>'
    m = next(m for t in _META_TAG_RE.finditer(html) if (m := _META_RE.search(t.group(0))))
    assert m.group(1) == "6.5.2"


@pytest.mark.parametrize("regex,tag", [
    (misconfigs._INSTALL_ACTIVE_RE, "<input"),
    (misconfigs._UPGRADE_ACTIVE_RE, "<form"),
    (content_analysis._IFRAME_RE, "<iframe"),
    (content_analysis._SCRIPT_SRC_RE, "<script"),
])
def test_other_html_patterns_are_linear(regex, tag):
    assert _timed(regex.search, tag * (TWO_MB // len(tag))) < 1
