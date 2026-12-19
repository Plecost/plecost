"""PC-BKP / PC-MED through a real Scanner.run()."""
from __future__ import annotations

import gzip

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
HOME = '<meta name="generator" content="WordPress 6.4.2" />'
IDS = ("PC-BKP-001", "PC-BKP-002", "PC-BKP-003", "PC-MED-001")


def _scan(**kw):
    opts = ScanOptions(url=BASE, modules=["fingerprint", "backups", "media"], **kw)
    return Scanner(opts).run()


def _found(result):
    return [f for f in result.findings if f.id in IDS]


async def test_soft_404_site_gives_zero_findings():
    page = "<html><body>Sorry, nothing here. DB_NAME DB_PASSWORD INSERT INTO</body></html>"
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=page, headers={"content-type": "text/html"}))
        assert _found(await _scan(deep=True)) == []


async def test_clean_site_gives_zero_findings():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{BASE}/wp-json/wp/v2/media").mock(return_value=httpx.Response(401, json={}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        assert _found(await _scan()) == []


async def test_exposed_site_reports_every_kind():
    index = '<title>Index of /wp-content/updraft</title><a href="site.zip">site.zip</a>'
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{BASE}/wp-config.php.swp").mock(return_value=httpx.Response(200, text="define('DB_PASSWORD','x');"))
        m.get(f"{BASE}/db.sql.gz").mock(return_value=httpx.Response(200, content=gzip.compress(b"-- dump")))
        m.get(f"{BASE}/wp-content/updraft/").mock(return_value=httpx.Response(
            200, text=index, headers={"content-type": "text/html"}))
        m.get(f"{BASE}/wp-json/wp/v2/media").mock(return_value=httpx.Response(
            200, json=[{"id": 1, "source_url": f"{BASE}/a.png"}]))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan()
    assert sorted(f.id for f in _found(result)) == list(IDS)
