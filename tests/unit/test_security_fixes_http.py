"""Security fixes in PlecostHTTPClient / ScanOptions: auth on redirects, scheme+port, userinfo, anonymous probes."""
import base64

import httpx
import pytest
import respx

from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions, strip_url_userinfo


def _basic(user: str, pwd: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode()


# --- finding 2: auth= only on hops with the original scheme+host+port ---

async def test_auth_is_not_sent_to_another_host_on_redirect():
    opts = ScanOptions(url="https://example.com")
    async with respx.mock:
        first = respx.get("https://example.com/a").mock(
            return_value=httpx.Response(302, headers={"location": "https://evil.example/x"}))
        evil = respx.get("https://evil.example/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/a", auth=("ck", "cs"))
    assert first.calls[0].request.headers["authorization"] == _basic("ck", "cs")
    assert "authorization" not in evil.calls[0].request.headers and "x-token" not in evil.calls[0].request.headers


async def test_auth_is_not_sent_on_https_to_http_downgrade_or_other_port():
    opts = ScanOptions(url="https://example.com:8443")
    async with respx.mock:
        respx.get("https://example.com:8443/a").mock(
            return_value=httpx.Response(302, headers={"location": "http://example.com:8443/b"}))
        down = respx.get("http://example.com:8443/b").mock(
            return_value=httpx.Response(302, headers={"location": "https://example.com/c"}))
        other_port = respx.get("https://example.com/c").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com:8443/a", auth=("ck", "cs"))
    assert "authorization" not in down.calls[0].request.headers
    assert "authorization" not in other_port.calls[0].request.headers


async def test_auth_is_kept_on_same_origin_redirect():
    opts = ScanOptions(url="https://example.com")
    async with respx.mock:
        respx.get("https://example.com/a").mock(
            return_value=httpx.Response(302, headers={"location": "/b"}))
        second = respx.get("https://example.com/b").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/a", auth=("ck", "cs"))
    assert second.calls[0].request.headers["authorization"] == _basic("ck", "cs")


# --- finding 4: user headers / cookie need the target's scheme and port ---

USER_HEADERS = {"X-Token": "t0k", "Authorization": _basic("u", "p"), "Cookie": "sess=abc"}


async def test_user_headers_and_cookie_are_dropped_on_downgrade_and_port_change():
    opts = ScanOptions(url="https://example.com:8443", headers=dict(USER_HEADERS))
    async with respx.mock:
        first = respx.get("https://example.com:8443/a").mock(
            return_value=httpx.Response(302, headers={"location": "http://example.com:8443/b"}))
        down = respx.get("http://example.com:8443/b").mock(
            return_value=httpx.Response(302, headers={"location": "https://example.com/c"}))
        port = respx.get("https://example.com/c").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com:8443/a")
    sent = first.calls[0].request.headers
    assert sent["x-token"] == "t0k" and sent["cookie"] == "sess=abc" and sent["authorization"] == _basic("u", "p")
    for call in (down.calls[0], port.calls[0]):
        h = call.request.headers
        assert "x-token" not in h and "cookie" not in h and "authorization" not in h


async def test_user_headers_follow_a_same_origin_redirect():
    opts = ScanOptions(url="https://example.com", headers=dict(USER_HEADERS))
    async with respx.mock:
        respx.get("https://example.com/a").mock(return_value=httpx.Response(302, headers={"location": "/b"}))
        second = respx.get("https://example.com/b").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/a")
    h = second.calls[0].request.headers
    assert h["x-token"] == "t0k" and h["cookie"] == "sess=abc"


async def test_scope_host_gets_headers_only_on_the_target_scheme():
    opts = ScanOptions(url="https://example.com", headers={"X-Token": "t0k"}, scope=["cdn.example.net"])
    async with respx.mock:
        https_ = respx.get("https://cdn.example.net/a").mock(return_value=httpx.Response(200))
        http_ = respx.get("http://cdn.example.net/a").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://cdn.example.net/a")
            await client.get("http://cdn.example.net/a")
    assert https_.calls[0].request.headers["x-token"] == "t0k"
    assert "x-token" not in http_.calls[0].request.headers


# --- finding 5: userinfo is stripped once, in ScanOptions ---

def test_userinfo_becomes_basic_authorization_and_leaves_the_url():
    opts = ScanOptions(url="https://us%40er:p%3Ass@staging.example.com:8443/blog")
    assert opts.url == "https://staging.example.com:8443/blog"
    assert opts.headers["Authorization"] == _basic("us@er", "p:ss")
    assert "p%3Ass" not in repr(opts) and "p:ss" not in repr(opts)


def test_explicit_authorization_header_wins_over_userinfo():
    url, headers = strip_url_userinfo("https://u:p@h.example", {"authorization": "Bearer x"})
    assert url == "https://h.example" and headers == {"authorization": "Bearer x"}


def test_url_without_userinfo_is_untouched():
    opts = ScanOptions(url="https://example.com/x@y")
    assert opts.url == "https://example.com/x@y" and opts.headers == {}


# --- finding 3: anonymous requests drop session credentials but keep the other user headers ---

async def test_anonymous_request_has_no_jar_cookie_but_keeps_user_headers():
    opts = ScanOptions(url="https://example.com", headers={"X-Token": "t0k"})
    async with respx.mock:
        respx.get("https://example.com/login").mock(
            return_value=httpx.Response(200, headers={"set-cookie": "wordpress_logged_in_x=1; Path=/"}))
        route = respx.get("https://example.com/probe").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/login")
            await client.get("https://example.com/probe")
            await client.get("https://example.com/probe", anonymous=True)
    normal, anon = (c.request.headers for c in route.calls)
    assert "wordpress_logged_in_x" in normal["cookie"] and normal["x-token"] == "t0k"
    assert "cookie" not in anon and anon["x-token"] == "t0k"
    assert anon["user-agent"] == "Plecost/4.0"


async def test_anonymous_request_drops_the_cookie_option():
    opts = ScanOptions(url="https://example.com", headers={"Cookie": "sess=abc"})
    async with respx.mock:
        route = respx.get("https://example.com/p").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/p")
            await client.get("https://example.com/p", anonymous=True)
    assert route.calls[0].request.headers["cookie"] == "sess=abc"
    assert "cookie" not in route.calls[1].request.headers


async def test_anonymous_request_keeps_no_cookie_across_a_redirect():
    opts = ScanOptions(url="https://example.com", headers={"X-Token": "t0k"})
    async with respx.mock:
        respx.get("https://example.com/login").mock(
            return_value=httpx.Response(200, headers={"set-cookie": "wordpress_logged_in_x=1; Path=/"}))
        respx.get("https://example.com/p").mock(return_value=httpx.Response(302, headers={"location": "/q"}))
        hop2 = respx.get("https://example.com/q").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/login")
            await client.get("https://example.com/p", anonymous=True)
    h = hop2.calls[0].request.headers
    assert "cookie" not in h and h["x-token"] == "t0k"


@pytest.mark.parametrize("vhost", ["blog.example.com"])
async def test_anonymous_request_still_uses_the_vhost(vhost):
    opts = ScanOptions(url="https://example.com", headers={"Host": vhost})
    async with respx.mock:
        route = respx.get("https://example.com/p").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/p", anonymous=True)
    assert route.calls[0].request.headers["host"] == vhost


async def test_anonymous_request_keeps_http_auth_on_target_origin_only():
    """--http-auth is transport auth: anonymous probes keep it on the target, never elsewhere."""
    opts = ScanOptions(url="https://example.com",
                       headers={"Authorization": _basic("u", "p"), "X-Token": "t0k"},
                       http_auth_header=_basic("u", "p"))
    async with respx.mock:
        respx.get("https://example.com/p").mock(
            return_value=httpx.Response(302, headers={"location": "https://evil.example/x"}))
        target = respx.get("https://example.com/q").mock(return_value=httpx.Response(200))
        evil = respx.get("https://evil.example/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/q", anonymous=True)
            await client.get("https://example.com/p", anonymous=True)
    anon = target.calls[0].request.headers
    assert anon["authorization"] == _basic("u", "p") and anon["x-token"] == "t0k"
    assert "authorization" not in evil.calls[0].request.headers and "x-token" not in evil.calls[0].request.headers


async def test_anonymous_request_drops_bearer_authorization_header():
    """Only the --http-auth value survives anonymous probes; a -H Authorization: Bearer does not (X-Token does)."""
    opts = ScanOptions(url="https://example.com", headers={"Authorization": "Bearer jwt.tok.en", "X-Token": "t0k"})
    async with respx.mock:
        route = respx.get("https://example.com/q").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            await client.get("https://example.com/q", anonymous=True)
            await client.get("https://example.com/q")
    assert "authorization" not in route.calls[0].request.headers
    assert route.calls[0].request.headers["x-token"] == "t0k"
    assert route.calls[1].request.headers["authorization"] == "Bearer jwt.tok.en"


def test_url_userinfo_basic_auth_is_marked_as_http_auth():
    opts = ScanOptions(url="https://u:p@example.com")
    assert opts.http_auth_header == _basic("u", "p")


async def test_redirect_to_another_port_is_not_followed():
    """No cross-protocol hops: a redirect may only go to 80, 443 or the target's own port."""
    opts = ScanOptions(url="https://example.com")
    async with respx.mock:
        respx.get("https://example.com/a").mock(
            return_value=httpx.Response(302, headers={"location": "http://example.com:6379/x"}))
        redis = respx.get("http://example.com:6379/x").mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(opts) as client:
            r = await client.get("https://example.com/a")
    assert r.status_code == 302
    assert not redis.called
