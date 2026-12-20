from __future__ import annotations

import time

import coredis
import httpx

from plecost import Scanner, ScanOptions


async def test_redis_ping_set_get_ex(redis_url: str) -> None:
    async with coredis.Redis.from_url(redis_url) as client:
        try:
            assert await client.ping() == b"PONG"
            await client.set("plecost:t3:k", "v", ex=30)
            assert await client.get("plecost:t3:k") == b"v"
            assert 0 < await client.ttl("plecost:t3:k") <= 30
        finally:
            await client.delete(["plecost:t3:k"])


async def test_scan_finds_akismet(fake_wordpress: str) -> None:
    opts = ScanOptions(url=fake_wordpress, allow_private_networks=True, force=True,
                       modules=["fingerprint", "plugins"], plugin_slugs=["akismet"])
    result = await Scanner(opts).run()
    assert result.is_wordpress is True
    assert any(p.slug == "akismet" for p in result.plugins)


async def test_slow_fake_wordpress_is_slow(slow_fake_wordpress: str) -> None:
    async with httpx.AsyncClient() as c:
        t0 = time.monotonic()
        assert (await c.get(slow_fake_wordpress + "/")).status_code == 200
        assert time.monotonic() - t0 >= 0.45
