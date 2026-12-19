import httpx
import pytest
import respx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, ScanOptions, Severity
from plecost.modules.fingerprint import FingerprintModule
from plecost.modules.http_headers import HTTPHeadersModule

URL = "https://example.com"


@pytest.mark.parametrize("method", ["get", "post", "head"])
async def test_body_truncated_at_cap(method):
    opts = ScanOptions(url=URL, max_response_bytes=1000)
    async with respx.mock:
        respx.route(host="example.com").mock(return_value=httpx.Response(200, content=b"a" * 5_000_000))
        async with PlecostHTTPClient(opts) as c:
            r = await getattr(c, method)(URL + "/x")
    assert r.status_code == 200
    if method != "head":
        assert len(r.content) == 1000 and r.text == "a" * 1000
        assert r.extensions["plecost_truncated"] is True


async def test_small_body_untouched_and_none_is_unlimited():
    async with respx.mock:
        respx.route(host="example.com").mock(return_value=httpx.Response(200, content=b"b" * 3000))
        async with PlecostHTTPClient(ScanOptions(url=URL, max_response_bytes=1000000)) as c:
            r = await c.get(URL + "/x")
            assert len(r.content) == 3000 and r.extensions["plecost_truncated"] is False
        async with PlecostHTTPClient(ScanOptions(url=URL, max_response_bytes=None)) as c:
            assert len((await c.get(URL + "/x")).content) == 3000


async def test_redirect_and_kwargs_still_work():
    async with respx.mock:
        respx.get(URL + "/a").mock(return_value=httpx.Response(302, headers={"location": URL + "/b"}))
        respx.get(URL + "/b").mock(return_value=httpx.Response(200, text="ok"))
        async with PlecostHTTPClient(ScanOptions(url=URL)) as c:
            assert (await c.get(URL + "/a")).text == "ok"
            r = await c.get(URL + "/a", follow_redirects=False)
            assert r.status_code == 302


def _finding(ev):
    return Finding(id="X", remediation_id="R", title="t", severity=Severity.LOW, description="d",
                   evidence=ev, remediation="r", references=[], cvss_score=None, module="m")


def test_evidence_cap():
    ctx = ScanContext(ScanOptions(url=URL, max_evidence_chars=10))
    ctx.add_finding(_finding({"a": "x" * 25, "b": "short", "n": 5}))
    ev = ctx.findings[0].evidence
    assert ev["a"] == "x" * 10 + "…[truncated 15 chars]" and ev["b"] == "short" and ev["n"] == 5


def test_evidence_no_cap():
    ctx = ScanContext(ScanOptions(url=URL, max_evidence_chars=None))
    ctx.add_finding(_finding({"a": "x" * 9000}))
    assert len(ctx.findings[0].evidence["a"]) == 9000


async def test_passive_fingerprint_skips_active_paths():
    ctx = ScanContext(ScanOptions(url=URL, passive_only=True))
    async with respx.mock:
        home = respx.get(URL + "/").mock(return_value=httpx.Response(200, text="<html>nothing</html>"))
        other = respx.route(url__regex=r".*/.+").mock(return_value=httpx.Response(200, text="Version: 6.0"))
        async with PlecostHTTPClient(ctx.opts) as c:
            await FingerprintModule().run(ctx, c)
    assert home.called and not other.called


async def test_passive_fingerprint_asset_ver():
    ctx = ScanContext(ScanOptions(url=URL, passive_only=True))
    html = '<link href="https://example.com/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2" />'
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=httpx.Response(200, text=html))
        async with PlecostHTTPClient(ctx.opts) as c:
            await FingerprintModule().run(ctx, c)
    assert ctx.wordpress_version == "6.4.2"


async def test_active_readme_finding_marked_active():
    ctx = ScanContext(ScanOptions(url=URL))
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=httpx.Response(200, text="plain"))
        respx.get(URL + "/readme.html").mock(return_value=httpx.Response(200, text="Version 6.1"))
        async with PlecostHTTPClient(ctx.opts) as c:
            await FingerprintModule().run(ctx, c)
    assert ctx.findings[0].evidence["method"] == "active"


async def test_header_disclosure_findings_passive():
    ctx = ScanContext(ScanOptions(url=URL))
    ctx.is_wordpress = True
    async with respx.mock:
        respx.get(URL + "/").mock(return_value=httpx.Response(
            200, text="x", headers={"Server": "Apache/2.4.41", "X-Powered-By": "PHP/7.4.3"}))
        async with PlecostHTTPClient(ctx.opts) as c:
            await HTTPHeadersModule().run(ctx, c)
    by = {f.id: f for f in ctx.findings}
    assert by["PC-HDR-007"].evidence["method"] == "passive"
    assert by["PC-HDR-008"].evidence == {"x-powered-by": "PHP/7.4.3", "method": "passive"}
