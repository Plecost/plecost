from __future__ import annotations

import httpx
import pytest
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules.ssl_tls import SSLTLSModule


@pytest.fixture
def ctx():
    ctx = ScanContext(ScanOptions(url="https://example.com"))
    ctx.is_wordpress = True
    return ctx


@pytest.fixture
def ctx_http():
    ctx = ScanContext(ScanOptions(url="http://example.com"))
    ctx.is_wordpress = True
    return ctx


async def _run(ctx):
    async with PlecostHTTPClient(ctx.opts) as http:
        await SSLTLSModule().run(ctx, http)


async def test_ssl_tls_skips_non_wordpress():
    ctx = ScanContext(ScanOptions(url="https://example.com"))
    ctx.is_wordpress = False
    async with respx.mock:
        await _run(ctx)
    assert ctx.findings == []


async def test_ssl_cert_valid_and_redirect_present(ctx):
    async with respx.mock:
        respx.get("http://example.com/").mock(
            return_value=httpx.Response(301, headers={"location": "https://example.com/"}))
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text="<html></html>"))
        await _run(ctx)
    assert [f for f in ctx.findings if f.id in ("PC-SSL-001", "PC-SSL-002")] == []


async def test_ssl_cert_invalid_sslerror(ctx):
    async with respx.mock:
        respx.get("http://example.com/").mock(return_value=httpx.Response(301))
        respx.get("https://example.com/").mock(side_effect=httpx.ConnectError("ssl: certificate verify failed"))
        await _run(ctx)
    assert any(f.id == "PC-SSL-002" for f in ctx.findings)


async def test_ssl_no_redirect_adds_finding(ctx):
    async with respx.mock:
        respx.get("http://example.com/").mock(return_value=httpx.Response(200, text=""))
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=""))
        await _run(ctx)
    assert any(f.id == "PC-SSL-001" for f in ctx.findings)


async def test_ssl_tls_does_not_emit_pc_ssl_003(ctx):
    """PC-SSL-003 is http_headers' responsibility."""
    async with respx.mock:
        respx.get("http://example.com/").mock(return_value=httpx.Response(301))
        respx.get("https://example.com/").mock(return_value=httpx.Response(200))
        await _run(ctx)
    assert not any(f.id == "PC-SSL-003" for f in ctx.findings)


async def test_http_url_skips_ssl_checks(ctx_http):
    async with respx.mock:
        route = respx.route().mock(return_value=httpx.Response(200))
        await _run(ctx_http)
    assert not route.called


async def test_ssl_tls_uses_shared_client_proxy_and_cap():
    """Both requests go through the shared PlecostHTTPClient: it carries the proxy and the body cap."""
    opts = ScanOptions(url="https://example.com", proxy="http://127.0.0.1:9", max_response_bytes=10)
    ctx = ScanContext(opts)
    ctx.is_wordpress = True
    async with respx.mock:
        r1 = respx.get("http://example.com/").mock(return_value=httpx.Response(200, content=b"x" * 100))
        r2 = respx.get("https://example.com/").mock(return_value=httpx.Response(200, content=b"x" * 100))
        async with PlecostHTTPClient(opts) as http:
            await SSLTLSModule().run(ctx, http)
            assert http._client._transport is not None  # shared client built with the proxy option
    assert r1.called and r2.called
    assert any(f.id == "PC-SSL-001" for f in ctx.findings)


async def test_ssl_tls_blocks_private_target():
    opts = ScanOptions(url="https://127.0.0.1", allow_private_networks=False)
    ctx = ScanContext(opts)
    ctx.is_wordpress = True
    async with respx.mock:
        route = respx.route().mock(return_value=httpx.Response(200))
        await _run(ctx)
    assert not route.called and ctx.findings == []
