"""PC-B through a real Scanner.run(): headers, scope, SSL no-downgrade, api.wordpress.org isolation."""
from __future__ import annotations

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

API = "https://api.wordpress.org/plugins/info/1.2/"
PAGE = (
    '<meta name="generator" content="WordPress 6.4.2" />'
    '<link href="/wp-content/plugins/adminer/a.css?ver=1.0" />'
)
DB = "sqlite+aiosqlite:///nonexistent.db"


def _opts(**kw) -> ScanOptions:
    base = {"url": "https://wp.test", "modules": ["fingerprint", "plugins"], "passive_only": True, "db_url": DB}
    return ScanOptions(**{**base, **kw})


async def test_headers_reach_target_not_wporg_not_evil():
    secret = {"X-Secret": "s3", "Cookie": "sid=1", "Host": "vh.test"}
    with respx.mock(assert_all_called=False) as m:
        target = m.get("https://wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
        m.get(url__startswith="https://wp.test/").mock(return_value=httpx.Response(404))
        api = m.get(API).mock(return_value=httpx.Response(200, json={"error": "closed", "closed": True}))
        result = await Scanner(_opts(headers=secret)).run()
    t = target.calls.last.request
    assert t.headers["x-secret"] == "s3" and t.headers["cookie"] == "sid=1" and t.headers["host"] == "vh.test"
    assert t.extensions["sni_hostname"] == "vh.test"
    assert api.called
    for c in api.calls:
        assert not ({"x-secret", "cookie"} & set(c.request.headers.keys()))
        assert c.request.headers["host"] == "api.wordpress.org"
    assert result.is_wordpress


async def test_secret_not_sent_to_cross_host_redirect():
    with respx.mock(assert_all_called=False) as m:
        m.get("https://wp.test/").mock(return_value=httpx.Response(302, headers={"location": "https://evil.example/"}))
        evil = m.get("https://evil.example/").mock(return_value=httpx.Response(200, text="x"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        await Scanner(_opts(headers={"X-Secret": "s3"}, force=True)).run()
    assert evil.called and all("x-secret" not in c.request.headers for c in evil.calls)


async def test_preflight_redirect_out_of_scope_is_recorded_and_stops():
    with respx.mock(assert_all_called=False) as m:
        m.get("https://wp.test/").mock(return_value=httpx.Response(301, headers={"location": "https://www.wp.test/"}))
        www = m.get("https://www.wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
        result = await Scanner(_opts(scope=["wp.test"])).run()
    assert not www.called
    errs = [e for e in result.errors if e.kind == "out_of_scope"]
    assert errs and "www.wp.test" in errs[0].error and "not a public address" not in errs[0].error
    assert not result.blocked and not result.findings


async def test_scope_wildcard_allows_redirect():
    with respx.mock(assert_all_called=False) as m:
        m.get("https://wp.test/").mock(return_value=httpx.Response(301, headers={"location": "https://www.wp.test/"}))
        m.get("https://www.wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(_opts(scope=["*.wp.test"], modules=["fingerprint"])).run()
    assert result.is_wordpress and not [e for e in result.errors if e.kind == "out_of_scope"]


async def test_scheduler_reports_out_of_scope_hop_from_module():
    with respx.mock(assert_all_called=False) as m:
        m.get("https://wp.test/").mock(return_value=httpx.Response(200, text="<html></html>"))
        m.get("https://wp.test/readme.html").mock(
            return_value=httpx.Response(302, headers={"location": "https://login.other.test/"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(_opts(scope=["wp.test"], modules=["fingerprint"], passive_only=False, force=True)).run()
    assert any(e.kind == "out_of_scope" and "login.other.test" in e.error for e in result.errors)


async def test_ssl_failure_with_credentials_is_not_downgraded():
    def side(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

    with respx.mock(assert_all_called=False) as m:
        route = m.route(url__regex=r".*").mock(side_effect=side)
        result = await Scanner(_opts(headers={"X-Api-Key": "k"})).run()
    assert route.call_count == 1  # no second attempt with verification off
    assert len(result.findings) == 1 and result.findings[0].id == "PC-PRE-002"
    assert "--no-verify-ssl" in result.findings[0].remediation
    assert [e for e in result.errors if e.module == "pre-flight"]


async def test_ssl_failure_without_credentials_still_retries():
    n = 0

    def side(request):
        nonlocal n
        n += 1
        if n == 1:
            raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]")
        return httpx.Response(200, text=PAGE)

    with respx.mock(assert_all_called=False) as m:
        m.route(url__regex=r"https://wp\.test/$").mock(side_effect=side)
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(_opts(modules=["fingerprint"])).run()
    assert result.is_wordpress and any(f.id == "PC-PRE-002" for f in result.findings)
