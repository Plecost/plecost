"""A clean site that answers every unknown path with 301 -> path/ -> 200 home page yields no false findings."""
import httpx
import respx

from plecost.models import ScanOptions, Severity
from plecost.scanner import Scanner

BASE = "https://example.com"
HOME = '<html><head><meta name="generator" content="WordPress 6.6"/></head><body>' + "x" * 5000 + "</body></html>"
_PROBED = ["woocommerce", "wp_ecommerce", "misconfigs", "emergency_scripts", "timthumb", "directory_listing"]


def _catch_all(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/" or path.endswith("/"):
        return httpx.Response(200, text=HOME, headers={"content-type": "text/html"})
    return httpx.Response(301, headers={"location": f"{BASE}{path}/"})


async def test_catch_all_site_has_no_false_positives() -> None:
    opts = ScanOptions(url=BASE, modules=["fingerprint", *_PROBED])
    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=_catch_all)
        result = await Scanner(opts).run()
    assert result.is_wordpress is True
    bad = [
        f.id for f in result.findings
        if f.module in ("woocommerce", "wp_ecommerce") or (f.module in _PROBED and f.severity >= Severity.MEDIUM)
    ]
    assert bad == []


async def test_catch_all_site_semi_active_no_false_positives() -> None:
    opts = ScanOptions(
        url=BASE, modules=["fingerprint", "woocommerce", "wp_ecommerce"],
        module_options={"woocommerce": {"mode": "semi-active"}, "wpec": {"mode": "semi-active"}},
    )
    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=_catch_all)
        result = await Scanner(opts).run()
    assert [f.id for f in result.findings if f.module in ("woocommerce", "wp_ecommerce")] == []
