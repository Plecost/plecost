"""_GuardedBackend: resolve once, vet every address, connect to the vetted IP only."""
from __future__ import annotations

import asyncio
import time

import httpcore
import httpx
import pytest

from plecost.engine import http_client
from plecost.engine.http_client import BlockedDestinationError, PlecostHTTPClient, _GuardedBackend, _is_public
from plecost.models import ScanOptions

STREAM = object()


@pytest.fixture
def spy(monkeypatch):
    """Patch _resolve (answers queued per call) and the inner connect_tcp."""
    state = {"answers": [], "resolutions": 0, "connects": [], "fail": set(), "hang": set()}

    async def resolve(host, port, timeout):
        state["resolutions"] += 1
        ans = state["answers"]
        a = ans.pop(0) if len(ans) > 1 else ans[0]
        if isinstance(a, Exception):
            raise a
        return a

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        state["connects"].append(host)
        if host in state["hang"]:
            await asyncio.sleep(100)
        if host in state["fail"]:
            raise httpcore.ConnectError("refused")
        return STREAM

    monkeypatch.setattr(http_client, "_resolve", resolve)
    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", connect_tcp)
    return state


async def test_public_connects_to_ip_never_hostname(spy):
    spy["answers"] = [["93.184.216.34"]]
    assert await _GuardedBackend().connect_tcp("wp.example.test", 443, timeout=1) is STREAM
    assert spy["connects"] == ["93.184.216.34"]


async def test_mixed_public_and_private_blocked(spy):
    spy["answers"] = [["93.184.216.34", "10.0.0.1"]]
    with pytest.raises(BlockedDestinationError):
        await _GuardedBackend().connect_tcp("wp.example.test", 443, timeout=1)
    assert spy["connects"] == []


@pytest.mark.parametrize("ip", [
    "::ffff:127.0.0.1", "169.254.169.254", "fe80::1%en0", "0.0.0.0",
    "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "::7f00:1", "::a9fe:a9fe", "::1", "::",
])
async def test_non_public_addresses_blocked(spy, ip):
    assert not _is_public(ip)
    spy["answers"] = [[ip]]
    with pytest.raises(BlockedDestinationError):
        await _GuardedBackend().connect_tcp("wp.example.test", 443, timeout=1)
    assert spy["connects"] == []


def test_public_addresses_stay_public():
    assert _is_public("93.184.216.34") and _is_public("2606:2800:220:1:248:1893:25c8:1946")
    assert _is_public("64:ff9b::5db8:d822")  # NAT64 of 93.184.216.34


@pytest.mark.parametrize("host", ["127.1", "2130706433", "0x7f.1", "localhost"])
async def test_real_resolver_normalises_ip_tricks(host):
    # Real _resolve: the OS turns these into 127.0.0.1, which must be refused.
    with pytest.raises(BlockedDestinationError):
        await _GuardedBackend().connect_tcp(host, 80, timeout=2)


async def test_rebinding_second_resolution_is_vetted(spy):
    spy["answers"] = [["93.184.216.34"], ["127.0.0.1"]]
    b = _GuardedBackend()
    assert await b.connect_tcp("wp.example.test", 80, timeout=1) is STREAM
    with pytest.raises(BlockedDestinationError):
        await b.connect_tcp("wp.example.test", 80, timeout=1)
    assert spy["resolutions"] == 2 and spy["connects"] == ["93.184.216.34"]


async def test_first_address_fails_second_succeeds(spy):
    spy["answers"] = [["93.184.216.34", "93.184.216.35"]]
    spy["fail"] = {"93.184.216.34"}
    assert await _GuardedBackend().connect_tcp("wp.example.test", 80, timeout=1) is STREAM
    assert spy["connects"] == ["93.184.216.34", "93.184.216.35"]


async def test_all_addresses_fail_raises_connect_error(spy):
    spy["answers"] = [["93.184.216.34"]]
    spy["fail"] = {"93.184.216.34"}
    with pytest.raises(httpcore.ConnectError):
        await _GuardedBackend().connect_tcp("wp.example.test", 80, timeout=1)


async def test_fifty_blackholed_addresses_bounded_by_one_timeout(spy):
    ips = [f"93.184.216.{i}" for i in range(1, 51)]
    spy["answers"] = [ips]
    spy["hang"] = set(ips)
    t0 = time.monotonic()
    with pytest.raises(httpcore.ConnectTimeout):
        await _GuardedBackend().connect_tcp("wp.example.test", 80, timeout=0.3)
    assert time.monotonic() - t0 <= 0.3 + 0.5
    assert len(spy["connects"]) <= http_client.MAX_CONNECT_ADDRESSES


async def test_unix_sockets_refused():
    with pytest.raises(BlockedDestinationError):
        await _GuardedBackend().connect_unix_socket("/var/run/docker.sock")


async def test_resolver_timeout_surfaces_as_connect_timeout(spy):
    spy["answers"] = [httpcore.ConnectTimeout("timed out resolving")]
    async with PlecostHTTPClient(ScanOptions(url="https://wp.example.test", allow_private_networks=False)) as c:
        with pytest.raises(httpx.ConnectTimeout):
            await c.get("https://wp.example.test/")


async def test_unresolvable_host_is_connect_error(spy):
    spy["answers"] = [[]]
    with pytest.raises(httpcore.ConnectError):
        await _GuardedBackend().connect_tcp("nope.example.test", 80, timeout=1)


def _backend(c: PlecostHTTPClient) -> object:
    return c._client._transport._pool._network_backend


async def test_canary_guard_installed_only_without_proxy(monkeypatch):
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    async with PlecostHTTPClient(ScanOptions(url="https://x.test", allow_private_networks=False)) as c:
        assert isinstance(_backend(c), _GuardedBackend)
    async with PlecostHTTPClient(ScanOptions(url="https://x.test", allow_private_networks=False,
                                             proxy="http://127.0.0.1:3128")) as c:
        assert not isinstance(_backend(c), _GuardedBackend)
    async with PlecostHTTPClient(ScanOptions(url="https://x.test")) as c:  # default: no guard
        assert not isinstance(_backend(c), _GuardedBackend)


async def test_env_proxy_is_not_silently_dropped(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
    async with PlecostHTTPClient(ScanOptions(url="https://x.test", allow_private_networks=False)) as c:
        assert not isinstance(_backend(c), _GuardedBackend)
        with pytest.raises(BlockedDestinationError):  # advisory pre-send check still applies
            await c.get("http://127.0.0.1/")
