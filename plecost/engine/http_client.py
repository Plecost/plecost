from __future__ import annotations

import asyncio
import ipaddress
import random
import re
import socket
import urllib.request
import zlib
from collections.abc import Iterable
from contextvars import ContextVar
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from aiolimiter import AsyncLimiter

from plecost.models import ScanOptions

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
]


MAX_REDIRECTS = 10

# Set by the scheduler around each module run; asyncio tasks copy the context, so concurrent modules stay apart.
current_module: ContextVar[str] = ContextVar("plecost_current_module", default="core")
MAX_BLOCKED_HOSTS = 50


class BlockedDestinationError(httpx.TransportError):
    """The target resolves to a non-public address and allow_private_networks is False."""


class OutOfScopeError(BlockedDestinationError):
    """A direct request to a host outside --scope."""


def _norm_host(host: str) -> str:
    """Lowercase, no trailing dot, IDNA (punycode) form: the one spelling scope checks compare."""
    h = host.strip().rstrip(".").lower()
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPAT = ipaddress.ip_network("::/96")
MAX_CONNECT_ADDRESSES = 4


def _is_public(addr: str) -> bool:
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64 or ip in _V4_COMPAT:  # 3.13 calls these "global": classify the embedded IPv4
            ip = ipaddress.IPv4Address(ip.packed[-4:])
    return ip.is_global and not ip.is_multicast


async def _resolve(host: str, port: int, timeout: float | None) -> list[str]:
    """Unique addresses of host, in resolver order."""
    try:
        async with asyncio.timeout(timeout):
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except TimeoutError as e:
        raise httpcore.ConnectTimeout(f"timed out resolving {host}") from e
    except OSError as e:
        raise httpcore.ConnectError(f"cannot resolve {host}: {e}") from e
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class _GuardedBackend(httpcore.AsyncNetworkBackend):
    """Resolve once, refuse if ANY address is non-public, connect to the vetted IP (no DNS rebinding)."""

    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        last: Exception | None = None
        try:
            # One budget for resolution plus every attempt: a hostile set of blackholed
            # A records must not multiply the timeout.
            async with asyncio.timeout(timeout):
                addrs = [host] if _is_ip(host) else await _resolve(host, port, timeout)
                if not addrs:
                    raise httpcore.ConnectError(f"cannot resolve {host}")
                if not all(_is_public(a) for a in addrs):
                    raise BlockedDestinationError(f"destination {host} is not a public address")
                for ip in addrs[:MAX_CONNECT_ADDRESSES]:
                    try:
                        return await self._inner.connect_tcp(
                            ip, port, timeout=timeout,
                            local_address=local_address, socket_options=socket_options)
                    except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                        last = e
        except TimeoutError as e:
            raise httpcore.ConnectTimeout(f"timed out connecting to {host}") from e
        raise last if last is not None else httpcore.ConnectError(f"cannot connect to {host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise BlockedDestinationError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _env_proxy_set() -> bool:
    return bool({"http", "https", "all"} & urllib.request.getproxies().keys())


def _bounded_decoder(encoding: str) -> zlib._Decompress | None:
    """Streaming decoder whose decompress(data, max_length) never expands past max_length.

    Only gzip/deflate are decoded (the request advertises just these). Anything else
    (br, zstd, stacked encodings) is kept raw: raw bytes cannot expand past the cap.
    """
    enc = encoding.strip().lower()
    if enc in ("gzip", "x-gzip"):
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if enc == "deflate":
        return zlib.decompressobj()
    return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


# Block pages of a WAF or front proxy: the bare nginx 403 page (`Server: nginx`, `<center>nginx</center>`, no version)
# that ModSecurity + OWASP CRS on nginx returns, or an explicit block message. Measured: an nginx origin with
# server_tokens on answers its own 403s with `nginx/<version>`, so those do not match; Apache's page does not either.
# shortcut: an origin with server_tokens off has the identical page; learn_origin_403() excludes it when the
# baseline path answers 403, otherwise such origins may be over-counted.
_WAF_BLOCK_RE = re.compile(rb"<center>\s*nginx\s*</center>|mod_?security|request blocked|access denied|blocked by", re.IGNORECASE)


class PlecostHTTPClient:
    def __init__(self, opts: ScanOptions) -> None:
        self._opts = opts
        ua = random.choice(_USER_AGENTS) if (opts.stealth or opts.random_user_agent) else opts.user_agent
        limits = httpx.Limits(
            max_connections=opts.concurrency,
            max_keepalive_connections=opts.concurrency,
        )
        # Connect-time guard: only without a proxy (a proxy resolves the target itself, so
        # egress policy must be enforced by the proxy; Plecost's DNS check is then advisory).
        # Env proxies count: httpx would ignore them once a transport is set, which would
        # silently bypass them, so they select the advisory path too.
        self._guarded = not (opts.allow_private_networks or opts.proxy or _env_proxy_set())
        transport: httpx.AsyncHTTPTransport | None = None
        if self._guarded:
            transport = httpx.AsyncHTTPTransport(verify=opts.verify_ssl, limits=limits)
            # httpx has no network_backend parameter; _pool is the one private attribute touched.
            transport._pool = httpcore.AsyncConnectionPool(
                ssl_context=httpx.create_ssl_context(verify=opts.verify_ssl),
                max_connections=limits.max_connections,
                max_keepalive_connections=limits.max_keepalive_connections,
                keepalive_expiry=limits.keepalive_expiry,
                network_backend=_GuardedBackend())
        self._client = httpx.AsyncClient(
            timeout=opts.timeout,
            verify=opts.verify_ssl,
            proxy=opts.proxy,
            transport=transport,
            limits=limits,
            headers={"user-agent": ua, "accept-encoding": "gzip, deflate"},
            follow_redirects=False,  # redirects are followed in _request, capped and guarded
        )
        self.origin_403_body: bytes | None = None  # the origin's own 403 page for a benign path
        self.requests_by_module: dict[str, int] = {}  # every request sent (each redirect hop counts), by module
        self.waf_blocks = 0  # 403 responses with a front-proxy/WAF block page (the pre-flight 403 aborts the scan)
        self.blocked: dict[str, str] = {}  # host -> url of the first refused request (read by the scheduler)
        self.out_of_scope: dict[str, str] = {}  # host -> url of the first request refused by --scope
        # Request shaping. User headers go only to the target host or --scope hosts; Host, SNI and
        # Cookie only to the target host itself (cookies: subdomains do NOT get them).
        target_url = httpx.URL(opts.url)
        self._target = _norm_host(target_url.host)
        self._scheme = target_url.scheme
        self._port = target_url.port  # None = the scheme's default
        self._scope = [_norm_host(h) for h in opts.scope]
        self._user_headers: dict[str, str] = {}
        self._vhost: str | None = None
        self._cookie: str | None = None
        for name, value in opts.headers.items():
            low = name.lower()
            if low == "host":
                self._vhost = value
            elif low == "cookie":
                self._cookie = value
            else:
                self._user_headers[low] = value
        vhost_name = urlsplit("//" + self._vhost).hostname if self._vhost else None
        self._sni = vhost_name if vhost_name and not _is_ip(vhost_name) else None
        self._limiter = AsyncLimiter(1, 1 / opts.rate_limit) if opts.rate_limit else None

    def _in_scope(self, host: str) -> bool:
        """Scope entries: exact host, or a leading '*.' wildcard (subdomains only, not the apex)."""
        for entry in self._scope:
            if entry.startswith("*."):
                if host.endswith(entry[1:]) and len(host) > len(entry) - 1:
                    return True
            elif host == entry:
                return True
        return False

    def _allowed(self, host: str) -> bool:
        return not self._scope or host == self._target or self._in_scope(host)

    def _shape(self, request: httpx.Request, skip: set[str], anonymous: bool = False) -> None:
        """Apply (target/scope hop) or strip (any other host) the user's headers, Host, SNI, cookie.

        httpx copies headers and extensions to the next redirect hop and only drops
        Authorization itself, so every hop is shaped here. User headers, --http-auth and --cookie
        need the target's scheme and port too (no https -> http downgrade leak); a scope host
        needs the target's scheme. anonymous=True drops only session credentials (jar cookie,
        --cookie, any Authorization other than --http-auth) and keeps every other user header
        (WAF-bypass tokens, CF-Access, X-* markers) so the site stays reachable.
        """
        host = _norm_host(request.url.host)
        is_target = host == self._target
        same_origin = is_target and request.url.scheme == self._scheme and request.url.port == self._port
        in_scope = not is_target and bool(self._scope) and self._in_scope(host) and request.url.scheme == self._scheme
        trusted = same_origin or in_scope
        for name, value in self._user_headers.items():
            if name in skip:
                continue
            # --http-auth (Basic) is transport auth, not a WordPress session: anonymous probes keep only that value
            # on the target origin so webshell checks still work on basic-auth staging sites.
            if anonymous and name == "authorization":
                keep = same_origin and value == self._opts.http_auth_header
            else:
                keep = trusted
            if keep:
                request.headers[name] = value
            elif request.headers.get(name) == value:
                default = self._client.headers.get(name)
                if default is None:
                    request.headers.pop(name, None)
                else:
                    request.headers[name] = default
        if self._cookie is not None and "cookie" not in skip:
            if same_origin and not anonymous:
                request.headers["cookie"] = self._cookie
            elif request.headers.get("cookie") == self._cookie:
                request.headers.pop("cookie", None)
        if is_target:
            if self._vhost is not None:
                request.headers["host"] = self._vhost
                if self._sni is not None:
                    request.extensions["sni_hostname"] = self._sni
        else:
            request.extensions.pop("sni_hostname", None)

    async def _stealth_delay(self) -> None:
        if self._opts.stealth:
            await asyncio.sleep(random.uniform(0.5, 2.0))

    def _count_waf_block(self, r: httpx.Response) -> None:
        if r.status_code == 403 and _WAF_BLOCK_RE.search(r.content[:4096]) and r.content != self.origin_403_body:
            self.waf_blocks += 1

    async def learn_origin_403(self, url: str) -> None:
        """Request a benign path; if the origin itself answers 403, its page is never a WAF block."""
        before = self.waf_blocks
        r = await self.get(url)
        if r.status_code == 403:
            self.origin_403_body = r.content
            self.waf_blocks = before

    def _record_blocked(self, request: httpx.Request) -> None:
        if len(self.blocked) < MAX_BLOCKED_HOSTS:
            self.blocked.setdefault(request.url.host, str(request.url))

    async def _guard(self, request: httpx.Request) -> None:
        """Pre-send SSRF check when allow_private_networks is False.

        Guarded transport: literal IPs only (DNS names are vetted at connect time by
        _GuardedBackend). Proxy / env-proxy path: the name is also resolved here, best
        effort only; with a proxy, egress policy must be enforced by the proxy.
        """
        if self._opts.allow_private_networks:
            return
        host = request.url.host
        try:
            if _is_ip(host):
                ok = _is_public(host)
            elif self._guarded:
                return
            else:
                infos = await asyncio.get_running_loop().getaddrinfo(host, None)
                ok = all(_is_public(str(i[4][0])) for i in infos)
        except (OSError, ValueError):
            return  # unresolvable: the connection itself will fail
        if not ok:
            self._record_blocked(request)
            raise BlockedDestinationError(
                f"destination {host} is not a public address", request=request
            )

    async def _read_body(self, r: httpx.Response, cap: int) -> tuple[bytes, bool]:
        """Read the DECODED body incrementally, never holding more than cap+1 bytes."""
        decoder = _bounded_decoder(r.headers.get("content-encoding", ""))
        body = bytearray()
        try:
            async for chunk in r.aiter_raw():
                if decoder is not None:
                    chunk = decoder.decompress(chunk, cap - len(body) + 1)
                body += chunk
                if len(body) > cap:
                    del body[cap:]
                    return bytes(body), True
        except zlib.error as e:
            raise httpx.DecodingError(str(e), request=r.request) from e
        return bytes(body), False

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Send a request, reading at most opts.max_response_bytes of the decoded body.

        Redirects are followed here (max 10 hops), each hop guarded and never read.
        A capped response stays usable (.text/.content) and carries
        extensions["plecost_truncated"] = True when bytes were dropped.
        """
        await self._stealth_delay()
        cap = self._opts.max_response_bytes
        follow = kwargs.pop("follow_redirects", self._opts.follow_redirects)
        anonymous = bool(kwargs.pop("anonymous", False))
        auth = kwargs.pop("auth", None)
        skip = {str(k).lower() for k in (kwargs.get("headers") or {})}  # per-request headers win
        request = self._client.build_request(method, url, **kwargs)
        origin = (request.url.scheme, _norm_host(request.url.host), request.url.port)
        for _ in range(MAX_REDIRECTS + 1):
            host = _norm_host(request.url.host)
            if not self._allowed(host):  # only reachable on the first hop: redirects are checked below
                self.out_of_scope.setdefault(host, str(request.url))
                raise OutOfScopeError(f"host {host} is outside --scope", request=request)
            if anonymous:
                request.headers.pop("cookie", None)  # build_request / httpx redirects merge the shared jar
            self._shape(request, skip, anonymous)
            if self._limiter is not None:
                await self._limiter.acquire()
            await self._guard(request)
            module = current_module.get()
            self.requests_by_module[module] = self.requests_by_module.get(module, 0) + 1
            try:
                # Credentials only on hops with the original scheme, host and port.
                hop = (request.url.scheme, host, request.url.port)
                send_kwargs: dict[str, Any] = {"auth": auth} if auth is not None and hop == origin else {}
                r = await self._client.send(request, stream=True, follow_redirects=False, **send_kwargs)
            except BlockedDestinationError:
                self._record_blocked(request)
                raise
            nxt = r.next_request
            if follow and nxt is not None:
                nxt_host = _norm_host(nxt.url.host)
                # A redirect may change host within scope, but never to another port than
                # 80/443 or the target's own (no cross-protocol hops to 22/25/6379...).
                port_ok = nxt.url.port in (None, 80, 443, self._port)
                if port_ok and self._allowed(nxt_host):
                    await r.aclose()  # redirect body is never read
                    request = nxt
                    continue
                # Not followed: the 3xx is returned and the host recorded for the scheduler.
                if len(self.out_of_scope) < MAX_BLOCKED_HOSTS:
                    self.out_of_scope.setdefault(nxt_host, str(nxt.url))
            try:
                if cap is None:
                    await r.aread()
                    self._count_waf_block(r)
                    return r
                content, truncated = await self._read_body(r, cap)
            finally:
                await r.aclose()
            r._content = content  # same state httpx's own aread() leaves behind
            r.extensions["plecost_truncated"] = truncated
            self._count_waf_block(r)
            return r
        raise httpx.TooManyRedirects(f"exceeded {MAX_REDIRECTS} redirects", request=request)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self._request("HEAD", url, **kwargs)

    async def __aenter__(self) -> PlecostHTTPClient:
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._client.__aexit__(*args)
