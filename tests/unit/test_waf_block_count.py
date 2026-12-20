import httpx
import pytest
import respx

from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions


# Captured: CRS block (Server: nginx) and nginx 1.30.9 origin directory 403 (/wp-content/uploads/)
CRS_403 = "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
ORIGIN_403 = CRS_403.replace("<center>nginx</center>", "<center>nginx/1.30.9</center>")


@pytest.mark.parametrize("status,body,counted", [
    (403, "<center>nginx</center>", 1),
    (403, "Request blocked by ModSecurity", 1),
    (403, ORIGIN_403, 0),
    (403, CRS_403, 1),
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


async def test_identical_origin_403_learned_at_start_is_not_counted() -> None:
    """server_tokens off: the origin's own page equals the CRS page; the baseline path tells them apart."""
    async with respx.mock:
        respx.get("https://example.com/wp-content/uploads/").mock(return_value=httpx.Response(403, text=CRS_403))
        respx.get("https://example.com/x").mock(return_value=httpx.Response(403, text=CRS_403))
        async with PlecostHTTPClient(ScanOptions(url="https://example.com")) as http:
            await http.learn_origin_403("https://example.com/wp-content/uploads/")
            await http.get("https://example.com/x")
            assert http.waf_blocks == 0
