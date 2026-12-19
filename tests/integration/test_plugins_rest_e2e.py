"""PC-D2 through a real Scanner.run(): stealth plugins found by REST namespace."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from plecost.models import ScanOptions
from plecost.modules import plugins as plugins_mod
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'
FIXTURE = json.loads((Path(__file__).parent.parent / "fixtures" / "rest_namespaces_fixture.json").read_text())


def _scan(**kw):
    opts = ScanOptions(url=BASE, modules=["fingerprint", "plugins"],
                       module_options={"plugins": {"wporg_check": "false"}}, **kw)
    return Scanner(opts).run()


def _target(m: respx.MockRouter, namespaces: list[str]):
    rest = m.get(f"{BASE}/wp-json/", params={"_fields": "namespaces"}).mock(
        return_value=httpx.Response(200, json={"namespaces": namespaces}))
    m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
    m.get(f"{BASE}/wp-content/plugins/stealth-forms/readme.txt").mock(
        return_value=httpx.Response(200, text="=== Stealth ===\nStable tag: 3.1.4\n"))
    m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
    return rest


def _patch(monkeypatch):
    monkeypatch.setattr(plugins_mod, "_rest_namespaces", lambda: FIXTURE["namespaces"])


async def test_wordlist_size_zero_still_finds_plugin_via_rest(monkeypatch):
    _patch(monkeypatch)
    with respx.mock(assert_all_called=False) as m:
        _target(m, ["oembed/1.0", "wp/v2", "stealth-forms/v1"])
        result = await _scan(plugin_wordlist_size=0)
    assert [(p.slug, p.version) for p in result.plugins] == [("stealth-forms", "3.1.4")]


async def test_passive_only_does_the_one_rest_get(monkeypatch):
    _patch(monkeypatch)
    with respx.mock(assert_all_called=False) as m:
        rest = _target(m, ["stealth-forms/v1"])
        result = await _scan(passive_only=True)
    assert rest.call_count == 1
    assert [p.slug for p in result.plugins] == ["stealth-forms"]
    assert not any("readme.txt" in str(c.request.url) for c in m.calls)


async def test_clean_site_with_core_namespaces_adds_no_plugin(monkeypatch):
    _patch(monkeypatch)
    with respx.mock(assert_all_called=False) as m:
        _target(m, ["oembed/1.0", "wp/v2", "wp-site-health/v1", "wp-block-editor/v1"])
        result = await _scan(plugin_wordlist_size=0)
    assert result.plugins == []
