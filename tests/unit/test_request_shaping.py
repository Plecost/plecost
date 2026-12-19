"""PC-B: header/Host/SNI/cookie scoping per hop, rate limit, --scope, follow_redirects default."""
from __future__ import annotations

import time

import httpx
import pytest
import respx

from plecost.engine.http_client import OutOfScopeError, PlecostHTTPClient
from plecost.models import ScanOptions

URL = "https://example.com"


def _opts(**kw) -> ScanOptions:
    return ScanOptions(url=URL, **kw)


def _redirect(to: str) -> httpx.Response:
    return httpx.Response(302, headers={"location": to})


async def test_user_headers_on_every_target_request():
    async with respx.mock:
        route = respx.get(URL + "/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"X-Api-Key": "k1"})) as http:
            await http.get(URL + "/x")
    assert route.calls.last.request.headers["x-api-key"] == "k1"


async def test_secret_header_never_reaches_cross_host_redirect():
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect("https://evil.example/"))
        evil = respx.get("https://evil.example/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={
                "X-Secret": "s", "Authorization": "Basic Zm9vOmJhcg==", "Cookie": "a=1", "Host": "vh.test",
        })) as http:
            r = await http.get(URL + "/")
    assert r.status_code == 200
    h = evil.calls.last.request
    assert "x-secret" not in h.headers and "authorization" not in h.headers and "cookie" not in h.headers
    assert h.headers["host"] == "evil.example"
    assert "sni_hostname" not in h.extensions


async def test_default_headers_survive_stripping():
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect("https://evil.example/"))
        evil = respx.get("https://evil.example/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"User-Agent": "Custom/1", "X-A": "1"}, user_agent="Plecost/4.0")) as http:
            await http.get(URL + "/")
    assert evil.calls.last.request.headers["user-agent"] == "Plecost/4.0"


async def test_host_and_sni_only_for_target_host():
    async with respx.mock:
        route = respx.get(URL + "/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"Host": "vh.test:8443"})) as http:
            await http.get(URL + "/x")
    req = route.calls.last.request
    assert req.headers["host"] == "vh.test:8443"
    assert req.extensions["sni_hostname"] == "vh.test"


async def test_ip_vhost_sets_no_sni():
    async with respx.mock:
        route = respx.get(URL + "/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"Host": "10.0.0.1"})) as http:
            await http.get(URL + "/")
    assert "sni_hostname" not in route.calls.last.request.extensions


async def test_cookie_only_exact_target_host_not_subdomain():
    opts = _opts(headers={"Cookie": "s=1"}, scope=["*.example.com"])
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect("https://www.example.com/"))
        sub = respx.get("https://www.example.com/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as http:
            await http.get(URL + "/")
    assert "cookie" not in sub.calls.last.request.headers


async def test_cookie_sent_to_target():
    async with respx.mock:
        route = respx.get(URL + "/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"Cookie": "s=1"})) as http:
            await http.get(URL + "/")
    assert route.calls.last.request.headers["cookie"] == "s=1"


async def test_scope_host_gets_headers_but_not_host_or_cookie():
    opts = _opts(headers={"X-A": "1", "Host": "vh.test", "Cookie": "c=1"}, scope=["cdn.example.net"])
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect("https://cdn.example.net/"))
        cdn = respx.get("https://cdn.example.net/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as http:
            await http.get(URL + "/")
    req = cdn.calls.last.request
    assert req.headers["x-a"] == "1" and "cookie" not in req.headers and req.headers["host"] == "cdn.example.net"


async def test_per_request_header_wins():
    async with respx.mock:
        route = respx.get(URL + "/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(headers={"Range": "bytes=0-9"})) as http:
            await http.get(URL + "/", headers={"Range": "bytes=0-4095"})
    assert route.calls.last.request.headers["range"] == "bytes=0-4095"


async def test_scope_redirect_not_followed_and_recorded():
    opts = _opts(scope=["example.com"])
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect("https://other.test/x"))
        other = respx.get("https://other.test/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as http:
            r = await http.get(URL + "/")
            assert r.status_code == 302 and not other.called
            assert list(http.out_of_scope) == ["other.test"]


async def test_scope_direct_request_raises():
    async with PlecostHTTPClient(_opts(scope=["example.com"])) as http:
        with pytest.raises(OutOfScopeError):
            await http.get("https://other.test/")
        assert "other.test" in http.out_of_scope and not http.blocked


@pytest.mark.parametrize("scope,host,ok", [
    (["*.example.net"], "a.example.net", True),
    (["*.example.net"], "example.net", False),
    (["*.example.net"], "evilexample.net", False),
    (["*.example.net"], "a.evilexample.net", False),
    (["CDN.Example.NET."], "cdn.example.net", True),
    (["bücher.example"], "xn--bcher-kva.example", True),
    (["a.*.example.net"], "a.b.example.net", False),
])
def test_scope_matching(scope, host, ok):
    http = PlecostHTTPClient(_opts(scope=scope))
    assert http._in_scope(host) is ok


async def test_follow_redirects_option_default():
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect(URL + "/b"))
        b = respx.get(URL + "/b").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(follow_redirects=False)) as http:
            r = await http.get(URL + "/")
            assert r.status_code == 302 and not b.called
            r = await http.get(URL + "/", follow_redirects=True)
            assert r.status_code == 200


async def test_rate_limit_spaces_requests_and_counts_hops():
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=_redirect(URL + "/b"))
        respx.get(URL + "/b").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts(rate_limit=20)) as http:
            t0 = time.monotonic()
            await http.get(URL + "/")  # 2 hops
            await http.get(URL + "/b")  # 3rd request
            elapsed = time.monotonic() - t0
    assert elapsed >= 0.09  # 3 requests at 20/s, no burst: at least 2 gaps of 0.05s


async def test_no_rate_limit_by_default():
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(_opts()) as http:
            t0 = time.monotonic()
            for _ in range(10):
                await http.get(URL + "/")
    assert time.monotonic() - t0 < 1
