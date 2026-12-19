"""Outdated/abandoned findings, KEV flag and old-schema migration through a real Scanner.run()."""
from __future__ import annotations

import httpx
import respx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, PluginsWordlist, ThemesWordlist
from plecost.database.update import _apply_sqlite_migrations, update_db
from plecost.models import ScanOptions
from plecost.scanner import Scanner
from tests.integration.test_update_db import _mock_github
from tests.signing_support import use_test_key

PAGE = (
    '<html><head><meta name="generator" content="WordPress 6.4.2" />'
    '<link rel="stylesheet" href="/wp-content/plugins/oldplug/a.css?ver=1.0" />'
    '<link rel="stylesheet" href="/wp-content/plugins/freshplug/a.css?ver=2.0" />'
    '<link rel="stylesheet" href="/wp-content/themes/oldtheme/style.css?ver=1.0" />'
    "</head><body></body></html>"
)


async def _seed(url: str) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            s.add_all([
                PluginsWordlist(slug="oldplug", last_updated="2019-01-01", active_installs=10, latest_version="2.0"),
                PluginsWordlist(slug="freshplug", last_updated="2999-01-01", active_installs=9, latest_version="2.0"),
                ThemesWordlist(slug="oldtheme", last_updated="2019-01-01", active_installs=5, latest_version="3.0"),
            ])
            await s.commit()
    finally:
        await engine.dispose()


def _mock_target() -> None:
    respx.get("https://wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
    respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))


@respx.mock
async def test_outdated_abandoned_findings_emitted(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'm.db'}"
    await _seed(url)
    respx.get("https://wp.test/wp-content/plugins/oldplug/readme.txt").mock(
        return_value=httpx.Response(200, text="=== Old ===\nStable tag: 1.0\n"))
    _mock_target()  # catch-all last: respx matches in order

    result = await Scanner(ScanOptions(
        url="https://wp.test", modules=["fingerprint", "plugins", "themes"], db_url=url,
    )).run()

    by_id = {f.id + ":" + (f.component or ""): f for f in result.findings}
    p1 = by_id["PC-PLG-001:oldplug"]
    assert (p1.severity.value, p1.component_type, p1.installed_version) == ("LOW", "plugin", "1.0")
    assert p1.evidence["method"] == "active"
    p2 = by_id["PC-PLG-002:oldplug"]
    assert p2.severity.value == "MEDIUM" and p2.evidence["last_updated"] == "2019-01-01"
    t = by_id["PC-THM-002:oldtheme"]
    assert (t.component_type, t.installed_version, t.evidence["method"]) == ("theme", "1.0", "passive")
    # freshplug: outdated? 2.0 == 2.0 -> no; not abandoned
    assert not [k for k in by_id if k.endswith(":freshplug")]


async def test_kev_flag_end_to_end(tmp_path, monkeypatch):
    use_test_key(monkeypatch)
    url = f"sqlite+aiosqlite:///{tmp_path / 'kev.db'}"
    with respx.mock(assert_all_called=False) as gh:
        _mock_github(gh)
        await update_db(url)
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:  # the shared fixture records have no version bounds
            await conn.execute(text("UPDATE normalized_vulns SET version_end_excl = '2.0'"))
    finally:
        await engine.dispose()
    with respx.mock(assert_all_called=False) as target:
        target.get("https://wp.test/wp-content/plugins/akismet/readme.txt").mock(
            return_value=httpx.Response(200, text="=== A ===\nStable tag: 1.0\n"))
        target.get("https://wp.test/").mock(return_value=httpx.Response(200, text=(
            '<meta name="generator" content="WordPress 6.4.2" />'
            '<link href="/wp-content/plugins/akismet/a.css?ver=1.0" />')))
        target.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await Scanner(ScanOptions(
            url="https://wp.test", modules=["fingerprint", "plugins", "cves"], db_url=url,
        )).run()
    kev = {f.cve_id: f.kev for f in result.findings if f.cve_id}
    assert kev == {"CVE-2026-0001": False, "CVE-2026-0002": True}


async def test_migration_adds_kev_to_old_schema(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'old.db'}"
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("CREATE TABLE normalized_vulns (id INTEGER PRIMARY KEY, cve_id TEXT)"))
            await conn.execute(text("INSERT INTO normalized_vulns (cve_id) VALUES ('CVE-1')"))
            for t in ("plugins_wordlist", "themes_wordlist"):
                await conn.execute(text(f"CREATE TABLE {t} (slug TEXT PRIMARY KEY)"))
            await _apply_sqlite_migrations(conn)
            await _apply_sqlite_migrations(conn)  # idempotent
            cols = {r[1] for r in (await conn.execute(text("PRAGMA table_info(normalized_vulns)"))).fetchall()}
            assert "kev" in cols
            row = (await conn.execute(text("SELECT kev FROM normalized_vulns"))).scalar()
            assert not row
    finally:
        await engine.dispose()
