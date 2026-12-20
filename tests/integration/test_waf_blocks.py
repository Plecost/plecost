"""WAF block pages (ModSecurity + OWASP CRS on nginx) are counted and reported; clean sites report nothing."""
from __future__ import annotations

import httpx
import respx

from plecost.models import ScanOptions, ScanResult
from plecost.scanner import Scanner

WP = '<meta name="generator" content="WordPress 6.4.2"/>'
# nginx's own 403 page: what the CRS container returns after ModSecurity denies (rule 949110)
CRS_403 = "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
# Apache's own directory 403 seen on the origin behind the WAF (not a WAF block)
APACHE_403 = "<h1>Forbidden</h1><hr><address>Apache/2.4.72 (Debian) Server at localhost Port 80</address>"


async def _scan(blocked_body: str | None, origin_403: bool = False) -> ScanResult:
    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "xmlrpc", "waf"],
                       db_url="sqlite+aiosqlite:///nonexistent.db")
    async with respx.mock:
        if blocked_body is not None:
            respx.get(url__regex=r".*xmlrpc\.php").mock(return_value=httpx.Response(403, text=blocked_body))
        if origin_403:
            respx.get(url__regex=r".*xmlrpc\.php").mock(return_value=httpx.Response(403, text=APACHE_403))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        return await Scanner(opts).run()


async def test_crs_block_pages_set_waf_and_finding() -> None:
    r = await _scan(CRS_403)
    assert r.waf_blocked_requests >= 1
    assert r.waf_detected
    f = [x for x in r.findings if x.id == "PC-WAF-002"]
    assert len(f) == 1 and f[0].evidence["blocked_requests"] == str(r.waf_blocked_requests)
    assert not r.blocked and not r.timed_out  # scan completed: not partial


async def test_clean_site_has_no_waf_finding() -> None:
    r = await _scan(None)
    assert r.waf_blocked_requests == 0
    assert r.waf_detected is None
    assert not [x for x in r.findings if x.id == "PC-WAF-002"]


async def test_origin_apache_403_is_not_a_waf_block() -> None:
    r = await _scan(None, origin_403=True)
    assert r.waf_blocked_requests == 0
