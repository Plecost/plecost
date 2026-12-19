from __future__ import annotations

import asyncio
import ipaddress
import random
import zlib
from typing import Any

import httpx

from plecost.models import ScanOptions

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
]


MAX_REDIRECTS = 10


class BlockedDestinationError(httpx.TransportError):
    """The target resolves to a non-public address and allow_private_networks is False."""


def _is_public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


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
        self._client = httpx.AsyncClient(
            timeout=opts.timeout,
            verify=opts.verify_ssl,
            proxy=opts.proxy,
            limits=limits,
            headers={"user-agent": ua, "accept-encoding": "gzip, deflate"},
            follow_redirects=False,  # redirects are followed in _request, capped and guarded
        )
        self._public_hosts: set[str] = set()
        self.blocked: dict[str, str] = {}  # host -> url of the first refused request (read by the scheduler)

    async def _stealth_delay(self) -> None:
        if self._opts.stealth:
            await asyncio.sleep(random.uniform(0.5, 2.0))

    async def _guard(self, request: httpx.Request) -> None:
        """Refuse non-public destinations (SSRF) when allow_private_networks is False.

        shortcut: the name is resolved here and again by httpx at connect time, so a
        DNS-rebinding server can answer public then private; upgrade to a custom
        transport that connects to the vetted IP if the scanner faces that threat.
        """
        if self._opts.allow_private_networks:
            return
        host = request.url.host
        if host in self._public_hosts:
            return
        try:
            addrs = [host] if _is_ip(host) else [
                str(info[4][0])
                for info in await asyncio.get_running_loop().getaddrinfo(host, None)
            ]
            ok = bool(addrs) and all(_is_public(a) for a in addrs)
        except (OSError, ValueError):
            return  # unresolvable: the connection itself will fail
        if not ok:
            self.blocked.setdefault(host, str(request.url))
            raise BlockedDestinationError(
                f"destination {host} is not a public address", request=request
            )
        self._public_hosts.add(host)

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
            r = await self._client.send(request, stream=True, follow_redirects=False, **send_kwargs)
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
