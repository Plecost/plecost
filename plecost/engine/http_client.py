from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import urllib.request
import zlib
from collections.abc import Iterable
from typing import Any

import httpcore
import httpx

from plecost.models import ScanOptions

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
]


MAX_REDIRECTS = 10
MAX_BLOCKED_HOSTS = 50


class BlockedDestinationError(httpx.TransportError):
    """The target resolves to a non-public address and allow_private_networks is False."""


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
        self.blocked: dict[str, str] = {}  # host -> url of the first refused request (read by the scheduler)

    async def _stealth_delay(self) -> None:
        if self._opts.stealth:
            await asyncio.sleep(random.uniform(0.5, 2.0))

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
        follow = kwargs.pop("follow_redirects", True)
        send_kwargs = {"auth": kwargs.pop("auth")} if "auth" in kwargs else {}
        request = self._client.build_request(method, url, **kwargs)
        for _ in range(MAX_REDIRECTS + 1):
            await self._guard(request)
            try:
                r = await self._client.send(request, stream=True, follow_redirects=False, **send_kwargs)
            except BlockedDestinationError:
                self._record_blocked(request)
                raise
            nxt = r.next_request
            if follow and nxt is not None:
                await r.aclose()  # redirect body is never read
                request = nxt
                continue
            try:
                if cap is None:
                    await r.aread()
                    return r
                content, truncated = await self._read_body(r, cap)
            finally:
                await r.aclose()
            r._content = content  # same state httpx's own aread() leaves behind
            r.extensions["plecost_truncated"] = truncated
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
