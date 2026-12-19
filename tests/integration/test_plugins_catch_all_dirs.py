"""Real Scanner.run() against the exact answers measured on the DVWP and a clean WordPress 7.2 (Apache, rewrite to
index.php): an absent plugin directory is the 200 homepage, a present one is 403 or an empty 200, and a missing
readme.txt is a 200 soft page (DVWP) or a 301 to "<path>/" (clean). Absent slugs must cost one request."""
from __future__ import annotations

import itertools

import httpx
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist
from plecost.models import ScanOptions
from plecost.scanner import Scanner

BASE = "https://wp.test"
PLUGINS = f"{BASE}/wp-content/plugins"
HOME = '<html><meta name="generator" content="WordPress 6.6.2" /><body>home</body></html>'
FORBIDDEN = "<html><h1>Forbidden</h1></html>"  # Apache 403 for a directory without index
README = "=== Plugin ===\nStable tag: {v}\n"
ABSENT = 25


async def _seed(url: str, slugs: list[str]) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add_all(PluginsWordlist(slug=sl, active_installs=10) for sl in slugs)
            s.add_all(PluginsWordlist(slug=f"absent-{i}", active_installs=5) for i in range(ABSENT))
            await s.commit()
    finally:
        await engine.dispose()


def _scan(url: str, **kw):
    return Scanner(ScanOptions(url=BASE, modules=["fingerprint", "plugins"], db_url=url,
                               module_options={"plugins": {"wporg_check": "false"}}, **kw)).run()


def _absent_paths(m: respx.MockRouter) -> list[str]:
    return [c.request.url.path for c in m.calls if "/absent-" in c.request.url.path]


async def test_dvwp_answers_directory_mode_one_request_per_absent_slug(tmp_path):
    """DVWP: random dir 200 homepage; yith dir 403; its readme.txt 200 soft text; README.txt is the real one."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'v.db'}"
    await _seed(url, ["yith-woocommerce-wishlist", "wpdiscuz"])
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{PLUGINS}/yith-woocommerce-wishlist/").mock(return_value=httpx.Response(403, text=FORBIDDEN))
        m.get(f"{PLUGINS}/yith-woocommerce-wishlist/readme.txt").mock(
            return_value=httpx.Response(200, text="DVWP mu-plugins fixture..."))
        m.get(f"{PLUGINS}/yith-woocommerce-wishlist/README.txt").mock(
            return_value=httpx.Response(200, text=README.format(v="2.2.9")))
        m.get(f"{PLUGINS}/wpdiscuz/").mock(return_value=httpx.Response(200, text=""))  # index.php: empty 200
        m.get(f"{PLUGINS}/wpdiscuz/readme.txt").mock(return_value=httpx.Response(200, text=README.format(v="7.0.4")))
        m.get(url__regex=rf"{PLUGINS}/.*/$").mock(return_value=httpx.Response(200, text=HOME))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text="DVWP mu-plugins fixture..."))
        result = await _scan(url, deep=True)
        absent = _absent_paths(m)
    assert {p.slug: p.version for p in result.plugins} == {"yith-woocommerce-wishlist": "2.2.9", "wpdiscuz": "7.0.4"}
    assert sorted(absent) == sorted(f"/wp-content/plugins/absent-{i}/" for i in range(ABSENT))


async def test_clean_wp_answers_directory_mode_one_request_per_absent_slug(tmp_path):
    """Clean WP 7.2: missing readme.txt is a 301 to "<path>/"; present dirs are 403 (akismet) or empty 200."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'c.db'}"
    await _seed(url, ["akismet", "wordpress-seo"])
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(f"{PLUGINS}/akismet/").mock(return_value=httpx.Response(403, text=FORBIDDEN))
        m.get(f"{PLUGINS}/akismet/readme.txt").mock(return_value=httpx.Response(403, text=FORBIDDEN))
        m.get(f"{PLUGINS}/wordpress-seo/").mock(return_value=httpx.Response(200, text=""))
        m.get(f"{PLUGINS}/wordpress-seo/readme.txt").mock(return_value=httpx.Response(200, text=README.format(v="29.1")))
        m.get(url__regex=rf"{PLUGINS}/.*/$").mock(return_value=httpx.Response(200, text=HOME))
        m.get(url__regex=rf"{PLUGINS}/.*/[A-Za-z]+\.txt$").mock(side_effect=lambda req: httpx.Response(
            301, headers={"location": str(req.url) + "/"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=HOME))
        result = await _scan(url, deep=True)
        absent = _absent_paths(m)
    assert {p.slug: p.version for p in result.plugins} == {"akismet": None, "wordpress-seo": "29.1"}
    assert sorted(absent) == sorted(f"/wp-content/plugins/absent-{i}/" for i in range(ABSENT))


async def test_unstable_catch_all_falls_back_and_redirected_readme_skips_case_variants(tmp_path):
    """Directories answer a different body every time (nonce): not a usable signal. readme.txt redirects like a
    random slug does, so the fallback must not also ask README.txt/Readme.txt for every absent slug."""
    url = f"sqlite+aiosqlite:///{tmp_path / 'u.db'}"
    await _seed(url, [])
    counter = itertools.count()
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=HOME))
        m.get(url__regex=rf"{PLUGINS}/[^/]+/$").mock(
            side_effect=lambda req: httpx.Response(200, text=f"{HOME}<!-- nonce {next(counter)} -->"))
        m.get(url__regex=rf"{PLUGINS}/.*/[A-Za-z]+\.txt$").mock(side_effect=lambda req: httpx.Response(
            301, headers={"location": str(req.url) + "/"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=HOME))
        result = await _scan(url, deep=True)
        absent = _absent_paths(m)
    assert result.plugins == []
    assert sorted(absent) == sorted(f"/wp-content/plugins/absent-{i}/readme.txt" for i in range(ABSENT))
