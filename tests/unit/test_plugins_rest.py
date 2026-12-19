"""PC-D2: stealth plugin detection through REST namespaces and the version fallback chain."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules import plugins as plugins_mod
from plecost.modules.plugins import PluginsModule, _changelog_file_version, _readme_version

BASE = "https://example.com"
P = f"{BASE}/wp-content/plugins"
FIXTURE = json.loads((Path(__file__).parent.parent / "fixtures" / "rest_namespaces_fixture.json").read_text())


@pytest.fixture(autouse=True)
def fixture_data(monkeypatch):
    monkeypatch.setattr(plugins_mod, "_rest_namespaces", lambda: FIXTURE["namespaces"])


def _ctx(**kw) -> ScanContext:
    c = ScanContext(ScanOptions(url=BASE, module_options={"plugins": {"wporg_check": "false"}}, **kw))
    c.is_wordpress = True
    return c


async def _run(ctx: ScanContext, wordlist=None) -> None:
    async with PlecostHTTPClient(ctx.opts) as http:
        await PluginsModule(wordlist=wordlist or []).run(ctx, http)


def _rest(m, body):
    return m.get(f"{BASE}/wp-json/", params={"_fields": "namespaces"}).mock(
        return_value=httpx.Response(200, text=body if isinstance(body, str) else json.dumps(body)))


async def test_rest_namespace_adds_plugin_with_method_rest_and_stable_tag():
    ctx = _ctx()
    with respx.mock(assert_all_called=False) as m:
        rest = _rest(m, {"namespaces": ["oembed/1.0", "wp/v2", "stealth-forms/v1"]})
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        m.get(f"{P}/stealth-forms/readme.txt").mock(return_value=httpx.Response(200, text="Stable tag: 3.1.4\n"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert rest.call_count == 1
    assert [(p.slug, p.version) for p in ctx.plugins] == [("stealth-forms", "3.1.4")]


async def test_core_only_namespaces_add_nothing():
    ctx = _ctx()
    with respx.mock(assert_all_called=False) as m:
        _rest(m, {"namespaces": ["oembed/1.0", "wp/v2", "wp-site-health/v1"]})
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert ctx.plugins == []


async def test_fallback_rest_route_and_truncated_json():
    ctx = _ctx()
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-json/", params={"_fields": "namespaces"}).mock(return_value=httpx.Response(404))
        m.get(f"{BASE}/", params={"rest_route": "/", "_fields": "namespaces"}).mock(
            return_value=httpx.Response(200, text='{"namespaces":["wp/v2","quiet-seo/v2","stealth-fo'))
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert [p.slug for p in ctx.plugins] == ["quiet-seo"]


async def test_passive_only_still_does_one_rest_get_and_no_other_probe():
    ctx = _ctx(passive_only=True)
    with respx.mock(assert_all_called=False) as m:
        rest = _rest(m, {"namespaces": ["stealth-forms/v1"]})
        readme = m.route(url__regex=r".*/readme\.txt").mock(return_value=httpx.Response(200, text="Stable tag: 1\n"))
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        await _run(ctx)
    assert rest.call_count == 1 and not readme.called
    assert [(p.slug, p.version) for p in ctx.plugins] == [("stealth-forms", None)]


async def test_trunk_stable_tag_falls_back_to_changelog_in_same_readme():
    ctx = _ctx()
    readme = "Stable tag: trunk\n== Changelog ==\n= 2.5.0 - 2026-01-01 =\n* x\n= 2.4.0 =\n"
    with respx.mock(assert_all_called=False) as m:
        _rest(m, {"namespaces": ["stealth-forms/v1"]})
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        m.get(f"{P}/stealth-forms/readme.txt").mock(return_value=httpx.Response(200, text=readme))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert ctx.plugins[0].version == "2.5.0"


async def test_changelog_files_used_when_readme_has_no_version_and_html_is_rejected():
    ctx = _ctx()
    with respx.mock(assert_all_called=False) as m:
        _rest(m, {"namespaces": ["stealth-forms/v1", "quiet-seo/v2"]})
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=""))
        m.get(f"{P}/stealth-forms/changelog.txt").mock(return_value=httpx.Response(200, text="<html><body>1.2.3 not found</body></html>"))
        m.get(f"{P}/stealth-forms/CHANGELOG.md").mock(return_value=httpx.Response(200, text="# Changelog\n\n## [4.0.1] - 2026\n- x\n"))
        m.get(f"{P}/quiet-seo/changelog.txt").mock(return_value=httpx.Response(200, text="= 7.7.7 =\n- x\n"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert {p.slug: p.version for p in ctx.plugins} == {"stealth-forms": "4.0.1", "quiet-seo": "7.7.7"}


async def test_html_qver_is_kept_when_no_readme_or_changelog():
    ctx = _ctx()
    html = '<script src="/wp-content/plugins/stealth-forms/a.js?ver=9.9.9"></script>'
    with respx.mock(assert_all_called=False) as m:
        _rest(m, {"namespaces": ["stealth-forms/v1"]})
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=html))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await _run(ctx)
    assert [(p.slug, p.version) for p in ctx.plugins] == [("stealth-forms", "9.9.9")]


def test_version_helpers():
    assert _readme_version("Stable tag: 1.2\n") == "1.2"
    assert _readme_version("Stable tag: trunk\n== Changelog ==\n= v3.0 =\n") == "3.0"
    assert _readme_version("no info") is None
    assert _changelog_file_version("<!DOCTYPE html><p>1.0</p>") is None
    assert _changelog_file_version("## 1.4.2\n") == "1.4.2"
    assert _changelog_file_version("Not a changelog\n") is None


def test_missing_data_file_gives_empty_map(monkeypatch):
    monkeypatch.undo()
    plugins_mod._rest_namespaces.cache_clear()
    assert isinstance(plugins_mod._rest_namespaces(), dict)


import pytest  # noqa: E402


@pytest.mark.parametrize("text,expected", [
    ("= 1.2.3 =", "1.2.3"), ("== 2.0 ==", "2.0"), ("## 3.4.5", "3.4.5"), ("### 3.4.5", "3.4.5"),
    ("### [1.0.1] - 2020-01-01", "1.0.1"), ("v4.5.6", "4.5.6"), ("1.2.3 (2020-01-01)", "1.2.3"),
    ("Intro\n\n## 1.9.0 - fix\n## 1.8.0", "1.9.0"),
    # prose and non-heading lines are not versions
    ("5.4 million downloads", None), ("1.5 times faster", None), ("2023 was great", None),
    ("1.2.3", None), ("= 5.4 million =", None), ("## 2.5 million users", None),
    ("See 1.2.3 (2020) for details", None), ("10 Things", None),
])
def test_changelog_file_heading_formats(text, expected):
    assert _changelog_file_version(text) == expected
