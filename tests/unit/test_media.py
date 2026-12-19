from __future__ import annotations

import httpx
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions
from plecost.modules.media import MediaModule

BASE = "https://wp.test"
ITEMS = [{"id": i, "source_url": f"{BASE}/wp-content/uploads/f{i}.pdf", "mime_type": "application/pdf"}
         for i in range(3)]


async def _run():
    opts = ScanOptions(url=BASE)
    ctx = ScanContext(opts)
    ctx.is_wordpress = True
    async with PlecostHTTPClient(opts) as http:
        await MediaModule().run(ctx, http)
    return ctx


async def test_rest_media_is_info_with_total_and_readable_urls():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-json/wp/v2/media").mock(return_value=httpx.Response(200, json=ITEMS, headers={"X-WP-Total": "57"}))
        ctx = await _run()
    (f,) = ctx.findings
    assert (f.id, f.severity.value, f.evidence["total"]) == ("PC-MED-001", "INFO", "57")
    assert isinstance(f.evidence["urls"], str) and f.evidence["urls"].count("\n") == 2


async def test_falls_back_to_rest_route_and_never_enumerates_attachment_ids():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/wp-json/wp/v2/media").mock(return_value=httpx.Response(404))
        m.get(f"{BASE}/", params={"rest_route": "/wp/v2/media"}).mock(return_value=httpx.Response(200, json=ITEMS))
        att = m.route(url__regex=r".*attachment_id.*").mock(return_value=httpx.Response(302))
        ctx = await _run()
    assert [f.id for f in ctx.findings] == ["PC-MED-001"] and not att.called


async def test_locked_down_empty_and_html_give_nothing():
    for resp in (httpx.Response(401, json={"code": "rest_forbidden"}), httpx.Response(200, json=[]),
                 httpx.Response(200, text="<html>home</html>")):
        with respx.mock(assert_all_called=False) as m:
            m.route(url__regex=r".*").mock(return_value=resp)
            assert (await _run()).findings == []
