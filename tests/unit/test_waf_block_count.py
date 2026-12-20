import httpx
import pytest
import respx

from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions


@pytest.mark.parametrize("status,body,counted", [
    (403, "<center>nginx</center>", 1),
    (403, "Request blocked by ModSecurity", 1),
    (403, "<address>Apache/2.4 Server at x</address>", 0),
    (404, "<center>nginx</center>", 0),
    (200, "<center>nginx</center>", 0),
])
async def test_count_waf_block(status: int, body: str, counted: int) -> None:
    async with respx.mock:
        respx.get("https://example.com/x").mock(return_value=httpx.Response(status, text=body))
        async with PlecostHTTPClient(ScanOptions(url="https://example.com")) as http:
            await http.get("https://example.com/x")
            assert http.waf_blocks == counted
