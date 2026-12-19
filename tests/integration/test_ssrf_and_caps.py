"""Real Scanner.run(): SSRF guard on redirect hops, capped redirect bodies, ssl_tls on the shared client."""
from __future__ import annotations

import httpx
import pytest
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

WP = '<meta name="generator" content="WordPress 6.4.2"/>'


def _opts(**kw) -> ScanOptions:
    return ScanOptions(url="https://example.com", modules=["fingerprint"], db_url="sqlite+aiosqlite:///nonexistent.db", **kw)


@pytest.mark.parametrize("target", ["http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data"])
async def test_redirect_to_private_blocked_and_recorded(target):
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(302, headers={"location": target}))
        inner = respx.route(url__regex=r"http://(127\.0\.0\.1|169\.254\.169\.254)/.*").mock(
            return_value=httpx.Response(200, text="secret"))
        result = await Scanner(_opts(allow_private_networks=False, force=True)).run()
    assert not inner.called
    assert any(e.kind == "blocked" and "not a public address" in e.error for e in result.errors), result.errors


async def test_redirect_to_private_allowed_when_enabled():
    async with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(302, headers={"location": "http://127.0.0.1/"}))
        inner = respx.get("http://127.0.0.1/").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(_opts()).run()
    assert inner.called
    assert not any("not a public address" in e.error for e in result.errors)


async def test_huge_redirect_body_capped_and_followed():
    class Huge(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("redirect body must not be read")
            yield b""  # pragma: no cover

    async with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(302, headers={"location": "https://example.com/home"}, stream=Huge()))
        final = respx.get("https://example.com/home").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(_opts()).run()
    assert final.called and result.is_wordpress


async def test_ssl_tls_requests_go_through_shared_client():
    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "ssl_tls"], db_url="sqlite+aiosqlite:///nonexistent.db")
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=WP))
        plain = respx.get("http://example.com/").mock(return_value=httpx.Response(200, text="no redirect"))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert plain.called
    assert any(f.id == "PC-SSL-001" for f in result.findings)
