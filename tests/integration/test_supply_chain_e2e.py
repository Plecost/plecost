"""PC-SUP-001 through a real Scanner.run(): premium plugins found by their oracle file, not by ?ver=."""
from __future__ import annotations

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
PRO = f"{BASE}/wp-content/plugins/nextend-smart-slider3-pro"
GF = f"{BASE}/wp-content/plugins/gravityforms"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'
README = "=== Smart Slider 3 Pro ===\nContributors: nextend\nStable tag: {}\n"


def _scan(**kw):
    opts = ScanOptions(url=BASE, modules=["fingerprint", "plugins", "supply_chain"],
                       module_options={"plugins": {"wporg_check": "false"}}, **kw)
    return Scanner(opts).run()


def _target(m: respx.MockRouter, home: str = HOME) -> None:
    m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=home))
    m.route(url__regex=r".*").mock(return_value=httpx.Response(404))


async def test_pro_found_by_readme_without_any_html_trace():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{PRO}/readme.txt").mock(return_value=httpx.Response(200, text=README.format("3.5.1.35")))
        _target(m)
        result = await _scan()
    (f,) = [f for f in result.findings if f.id == "PC-SUP-001"]
    assert (f.severity.value, f.component, f.installed_version) == ("CRITICAL", "nextend-smart-slider3-pro", "3.5.1.35")
    assert f.evidence["source"].startswith("https://patchstack.com/")


async def test_passive_only_sends_no_probe_and_finds_nothing():
    with respx.mock(assert_all_called=False) as m:
        probe = m.route(url__regex=r".*/plugins/(nextend-smart-slider3-pro|gravityforms)/.*").mock(
            return_value=httpx.Response(200, text=README.format("3.5.1.35")))
        _target(m)
        result = await _scan(passive_only=True)
    assert not probe.called and not [f for f in result.findings if f.id == "PC-SUP-001"]


async def test_hash_qver_asset_gives_no_version_and_no_finding():
    home = HOME + '<script src="/wp-content/plugins/nextend-smart-slider3-pro/x.js?ver=d41d8cd98f00b204"></script>'
    with respx.mock(assert_all_called=False) as m:
        _target(m, home)
        result = await _scan()
    assert [p.version for p in result.plugins if p.slug == "nextend-smart-slider3-pro"] == [None]
    assert not [f for f in result.findings if f.id in ("PC-SUP-001",) or f.id.startswith("PC-CVE")]


async def test_plain_qver_of_a_premium_plugin_is_not_trusted():
    home = HOME + '<script src="/wp-content/plugins/nextend-smart-slider3-pro/x.js?ver=3.5.1.35"></script>'
    with respx.mock(assert_all_called=False) as m:
        _target(m, home)
        result = await _scan()
    assert not [f for f in result.findings if f.id == "PC-SUP-001"]


async def test_fixed_release_and_free_edition_do_not_match():
    home = HOME + '<link href="/wp-content/plugins/smart-slider-3/a.css?ver=3.5.1.35">'
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{PRO}/readme.txt").mock(return_value=httpx.Response(200, text=README.format("3.5.1.36")))
        m.get(f"{BASE}/wp-content/plugins/smart-slider-3/readme.txt").mock(
            return_value=httpx.Response(200, text=README.format("3.5.1.35")))
        _target(m, home)
        result = await _scan()
    assert [p.version for p in result.plugins if p.slug == "smart-slider-3"] == ["3.5.1.35"]
    assert not [f for f in result.findings if f.id == "PC-SUP-001"]


async def test_gravityforms_some_copies_is_high_with_condition():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{GF}/change_log.txt").mock(return_value=httpx.Response(
            200, text="### 2.9.12 | 2025-07-10\n- Fixed.\n### 2.9.11 | 2025-06-26\n"))
        _target(m)
        result = await _scan()
    (f,) = [f for f in result.findings if f.id == "PC-SUP-001"]
    assert f.severity.value == "HIGH" and "manual downloads" in f.evidence["condition"]
    assert f.installed_version == "2.9.12"


async def test_extra_probe_count_is_computed_from_the_data_file():
    from plecost.modules.supply_chain import oracle_probes
    with respx.mock(assert_all_called=False) as m:
        probe = m.route(url__regex=r".*/plugins/(nextend-smart-slider3-pro|gravityforms)/.*").mock(
            return_value=httpx.Response(404))
        _target(m)
        await _scan()
    assert probe.call_count == len(oracle_probes())
