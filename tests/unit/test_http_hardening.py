"""Decompression bombs, manual capped redirects, SSRF guard, nested evidence caps, timeout classification."""
from __future__ import annotations

import asyncio
import gzip
import tracemalloc

import httpx
import pytest
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import BlockedDestinationError, PlecostHTTPClient
from plecost.engine.scheduler import Scheduler
from plecost.models import Finding, ScanOptions, Severity
from plecost.modules.base import ScanModule

URL = "https://example.com"


async def test_gzip_bomb_is_capped_without_materialising():
    # Real socket: respx decodes bodies itself, which would hide the production path.
    bomb = gzip.compress(b"\0" * 50_000_000, 1)
    head = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n"
            b"Connection: close\r\n\r\n" % len(bomb))

    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(head + bomb)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    cap = 100_000
    try:
        async with PlecostHTTPClient(ScanOptions(url=URL, max_response_bytes=cap)) as c:
            tracemalloc.start()
            r = await c.get(f"http://127.0.0.1:{port}/b")
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
    finally:
        server.close()
        await server.wait_closed()
    assert len(r.content) == cap and r.extensions["plecost_truncated"] is True
    assert peak < 10_000_000  # a full expansion would be 50 MB


async def test_gzip_small_body_decoded_and_corrupt_raises():
    async with respx.mock:
        respx.get(URL + "/ok").mock(return_value=httpx.Response(
            200, stream=httpx.ByteStream(gzip.compress(b"hello")), headers={"content-encoding": "gzip"}))
        respx.get(URL + "/bad").mock(return_value=httpx.Response(
            200, stream=httpx.ByteStream(b"not gzip at all"), headers={"content-encoding": "gzip"}))
        async with PlecostHTTPClient(ScanOptions(url=URL)) as c:
            assert (await c.get(URL + "/ok")).text == "hello"
            with pytest.raises(httpx.DecodingError):
                await c.get(URL + "/bad")


async def test_redirect_body_is_never_read():
    class Boom(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("redirect body was read")
            yield b""  # pragma: no cover

    async with respx.mock:
        respx.get(URL + "/a").mock(return_value=httpx.Response(
            302, headers={"location": URL + "/b"}, stream=Boom()))
        respx.get(URL + "/b").mock(return_value=httpx.Response(200, text="ok"))
        async with PlecostHTTPClient(ScanOptions(url=URL)) as c:
            assert (await c.get(URL + "/a")).text == "ok"


async def test_redirect_loop_and_method_semantics():
    async with respx.mock:
        respx.get(URL + "/loop").mock(return_value=httpx.Response(302, headers={"location": URL + "/loop"}))
        post = respx.post(URL + "/p").mock(return_value=httpx.Response(303, headers={"location": URL + "/g"}))
        get = respx.get(URL + "/g").mock(return_value=httpx.Response(200, text="done"))
        async with PlecostHTTPClient(ScanOptions(url=URL)) as c:
            with pytest.raises(httpx.TooManyRedirects):
                await c.get(URL + "/loop")
            r = await c.post(URL + "/p", data={"a": "b"})
    assert post.called and get.called and r.text == "done"


@pytest.fixture
def fake_dns(monkeypatch):
    table: dict[str, str] = {}

    async def getaddrinfo(self, host, port, **kw):
        return [(2, 1, 6, "", (table[host], 0))]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", getaddrinfo)
    return table


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "0.0.0.0", "224.0.0.1",
    "::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
])
async def test_private_literals_blocked(ip):
    host = f"[{ip}]" if ":" in ip else ip
    async with respx.mock:
        route = respx.route().mock(return_value=httpx.Response(200))
        async with PlecostHTTPClient(ScanOptions(url=URL, allow_private_networks=False)) as c:
            with pytest.raises(BlockedDestinationError):
                await c.get(f"http://{host}/")
    assert not route.called


async def test_private_dns_and_redirect_hop_blocked(fake_dns):
    fake_dns.update({"example.com": "93.184.216.34", "evil.test": "169.254.169.254"})
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=httpx.Response(302, headers={"location": "http://evil.test/meta"}))
        meta = respx.get("http://evil.test/meta").mock(return_value=httpx.Response(200, text="secret"))
        async with PlecostHTTPClient(ScanOptions(url=URL, allow_private_networks=False)) as c:
            with pytest.raises(BlockedDestinationError):
                await c.get(URL + "/")
    assert not meta.called


async def test_private_allowed_by_default():
    async with respx.mock:
        respx.get("http://127.0.0.1/").mock(return_value=httpx.Response(200, text="lab"))
        async with PlecostHTTPClient(ScanOptions(url="http://127.0.0.1")) as c:
            assert (await c.get("http://127.0.0.1/")).text == "lab"


def _finding(**kw):
    base = dict(id="X", remediation_id="R", title="t", severity=Severity.LOW, description="d",
                evidence={}, remediation="r", references=[], cvss_score=None, module="m")
    base.update(kw)
    return Finding(**base)


def test_evidence_nested_and_sizes_capped():
    ctx = ScanContext(ScanOptions(url=URL, max_evidence_chars=10))
    ev = {"n": {"deep": ["y" * 50, {"z": "w" * 50}]}, "many": list(range(500)), "t": ("a" * 20,)}
    ctx.add_finding(_finding(evidence=ev, title="T" * 1000, description="D" * 50))
    f = ctx.findings[0]
    assert f.evidence["n"]["deep"][0].startswith("y" * 10 + "…[truncated 40")
    assert f.evidence["n"]["deep"][1]["z"].startswith("w" * 10 + "…")
    assert len(f.evidence["many"]) == 201 and f.evidence["many"][-1] == "...300 more"
    assert f.evidence["t"][0].startswith("a" * 10 + "…")
    assert len(f.title) == 300 and f.description.startswith("D" * 10 + "…")


class _Internal(ScanModule):
    name = "internal"
    depends_on: list[str] = []

    async def run(self, ctx, http):
        raise TimeoutError("upstream read timed out")


class _Slow(ScanModule):
    name = "slow"
    depends_on: list[str] = []

    async def run(self, ctx, http):
        await asyncio.sleep(5)


async def test_internal_timeout_not_reported_as_module_deadline():
    ctx = ScanContext(ScanOptions(url=URL, module_timeout=0.05))
    async with PlecostHTTPClient(ctx.opts) as http:
        await Scheduler([_Internal(), _Slow()]).run(ctx, http)
    assert ctx.coverage["internal"].status == "failed"
    assert ctx.coverage["slow"].status == "timed_out"
    errs = {e.module: e for e in ctx.errors}
    assert errs["internal"].kind == "timeout" and "upstream read timed out" in errs["internal"].error
    assert errs["slow"].error == "module exceeded 0.05s"
