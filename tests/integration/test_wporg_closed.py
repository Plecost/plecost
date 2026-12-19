"""PC-PLG-003 (closed on WordPress.org) and PC-THM-003 (abandoned theme) through a real Scanner.run()."""
from __future__ import annotations

import httpx
import pytest
import respx

from plecost.models import ScanOptions
from plecost.modules.plugins import _wporg_status
from plecost.scanner import Scanner
from tests.integration.test_outdated_kev import _seed

API = "https://api.wordpress.org/plugins/info/1.2/"
PAGE = (
    '<meta name="generator" content="WordPress 6.4.2" />'
    '<link href="/wp-content/plugins/adminer/a.css?ver=1.0" />'
    '<link href="/wp-content/plugins/..evil/a.css?ver=1.0" />'
)
CLOSED = {"error": "closed", "name": "Adminer", "slug": "adminer", "closed": True,
          "closed_date": "2016-11-21", "reason": "security-issue", "reason_text": "Security Issue"}


def _mock_target(m: respx.MockRouter) -> None:
    m.get("https://wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
    m.get(url__startswith="https://wp.test/").mock(return_value=httpx.Response(404))


async def _scan(**kw):
    return await Scanner(ScanOptions(
        url="https://wp.test", modules=["fingerprint", "plugins"], passive_only=True, **kw)).run()


async def test_closed_plugin_high_when_security():
    with respx.mock(assert_all_called=False) as m:
        api = m.get(API).mock(return_value=httpx.Response(200, json=CLOSED))
        _mock_target(m)
        result = await _scan()
    f = next(f for f in result.findings if f.id == "PC-PLG-003")
    assert (f.severity.value, f.component, f.component_type, f.installed_version) == ("HIGH", "adminer", "plugin", "1.0")
    assert f.evidence["closed_date"] == "2016-11-21" and f.evidence["reason"] == "Security Issue"
    assert api.call_count == 1  # invalid slug was never sent
    assert api.calls[0].request.url.params["request[slug]"] == "adminer"


async def test_closed_plugin_medium_when_not_security():
    body = {**CLOSED, "reason": "guideline-violation", "reason_text": "Guideline Violation"}
    with respx.mock(assert_all_called=False) as m:
        m.get(API).mock(return_value=httpx.Response(200, json=body))
        _mock_target(m)
        result = await _scan()
    assert next(f for f in result.findings if f.id == "PC-PLG-003").severity.value == "MEDIUM"


@pytest.mark.parametrize(("resp", "status"), [
    (httpx.Response(200, json={"name": "Adminer", "slug": "adminer"}), "listed"),
    (httpx.Response(404, json={"error": "Plugin not found."}), "not_listed"),
])
async def test_open_or_unknown_plugin_no_finding(resp, status):
    with respx.mock(assert_all_called=False) as m:
        m.get(API).mock(return_value=resp)
        _mock_target(m)
        result = await _scan()
    assert not [f for f in result.findings if f.id == "PC-PLG-003"]
    assert not result.errors
    assert next(p for p in result.plugins if p.slug == "adminer").wporg_status == status


async def test_wporg_failure_leaves_status_none():
    with respx.mock(assert_all_called=False) as m:
        m.get(API).mock(return_value=httpx.Response(500))
        _mock_target(m)
        result = await _scan()
    assert next(p for p in result.plugins if p.slug == "adminer").wporg_status is None
    assert any(e.target == "wordpress.org:adminer" for e in result.errors)


async def test_closed_plugin_status_and_json_output():
    with respx.mock(assert_all_called=False) as m:
        m.get(API).mock(return_value=httpx.Response(200, json=CLOSED))
        _mock_target(m)
        result = await _scan()
    assert next(p for p in result.plugins if p.slug == "adminer").wporg_status == "closed"
    assert result.to_dict()["plugins"][0]["wporg_status"] == "closed"


async def test_wporg_check_disabled_leaves_status_none():
    with respx.mock(assert_all_called=False) as m:
        api = m.get(API).mock(return_value=httpx.Response(200, json=CLOSED))
        _mock_target(m)
        result = await _scan(module_options={"plugins": {"wporg_check": "false"}})
    assert api.call_count == 0
    assert next(p for p in result.plugins if p.slug == "adminer").wporg_status is None


@pytest.mark.parametrize("resp", [
    httpx.Response(500), httpx.Response(200, text="not json"), httpx.TimeoutException("slow"),
])
async def test_wporg_failure_records_error_and_scan_survives(resp):
    with respx.mock(assert_all_called=False) as m:
        m.get(API).mock(side_effect=resp if isinstance(resp, Exception) else None,
                        return_value=None if isinstance(resp, Exception) else resp)
        _mock_target(m)
        result = await _scan()
    assert not [f for f in result.findings if f.id == "PC-PLG-003"]
    assert [e.target for e in result.errors if e.module == "plugins"] == ["wordpress.org:adminer"]
    assert result.findings  # scan still produced its other findings


async def test_wporg_check_disabled_makes_no_request():
    with respx.mock(assert_all_called=False) as m:
        api = m.get(API).mock(return_value=httpx.Response(200, json=CLOSED))
        _mock_target(m)
        result = await _scan(module_options={"plugins": {"wporg_check": "false"}})
    assert not api.called
    assert not [f for f in result.findings if f.id == "PC-PLG-003"]


async def test_oversized_response_rejected():
    big = httpx.Response(200, content=b" " * 1_100_000)
    async with httpx.AsyncClient() as client:
        with respx.mock() as m:
            m.get(API).mock(return_value=big)
            with pytest.raises(ValueError):
                await _wporg_status(client, "adminer")


async def test_abandoned_theme_finding(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'm.db'}"
    await _seed(url)
    with respx.mock(assert_all_called=False) as m:
        m.get("https://wp.test/").mock(return_value=httpx.Response(200, text=(
            '<meta name="generator" content="WordPress 6.4.2" />'
            '<link href="/wp-content/themes/oldtheme/style.css?ver=1.0" />')))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(ScanOptions(
            url="https://wp.test", modules=["fingerprint", "themes"], db_url=url)).run()
    f = next(f for f in result.findings if f.id == "PC-THM-003")
    assert (f.severity.value, f.component_type, f.evidence["last_updated"]) == ("MEDIUM", "theme", "2019-01-01")
