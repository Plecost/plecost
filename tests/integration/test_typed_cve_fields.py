"""Typed CVE fields on Finding survive a real Scanner.run() and ScanResult.to_dict()."""
from __future__ import annotations

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from plecost.database.models import Base, NormalizedVuln
from plecost.models import ScanOptions
from plecost.reporters.json_reporter import JSONReporter
from plecost.scanner import Scanner

PAGE = (
    '<html><head><meta name="generator" content="WordPress 6.4.2" />'
    '<link rel="stylesheet" href="/wp-content/plugins/woocommerce/a.css?ver=8.1.0" />'
    "</head><body></body></html>"
)


@pytest.fixture
async def db_url(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'typed.db'}"
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            session.add(NormalizedVuln(
                cve_id="CVE-2024-TYPED", software_type="plugin", slug="woocommerce",
                cpe_vendor="woocommerce", cpe_product="woocommerce", match_confidence=1.0,
                version_start_incl="8.0.0", version_end_excl="8.3.0", cvss_score=9.8,
                severity="CRITICAL", title="Typed RCE", description="RCE",
                remediation="Update", references_json="[]", has_exploit=True,
                published_at="2024-01-01",
            ))
            await session.commit()
    finally:
        await engine.dispose()
    return url


@respx.mock
async def test_scan_populates_typed_cve_fields(db_url):
    respx.get("https://wp.test/").mock(return_value=httpx.Response(200, text=PAGE))
    respx.get("https://wp.test/wp-content/plugins/woocommerce/readme.txt").mock(
        return_value=httpx.Response(200, text="=== WooCommerce ===\nStable tag: 8.1.0\n"))
    respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))

    result = await Scanner(ScanOptions(
        url="https://wp.test", modules=["fingerprint", "plugins", "cves"], db_url=db_url,
    )).run()

    f = next(x for x in result.findings if x.id == "PC-CVE-CVE-2024-TYPED")
    assert (f.cve_id, f.has_exploit, f.kev) == ("CVE-2024-TYPED", True, False)
    assert (f.component, f.component_type) == ("woocommerce", "plugin")
    assert (f.installed_version, f.fixed_version) == ("8.1.0", "8.3.0")
    assert f.affected_range == "8.0.0–8.3.0"
    assert f.cvss == 9.8 and f.cvss_vector is None
    assert f.cvss_score == f.cvss  # deprecated alias stays consistent through a real scan

    d = next(x for x in result.to_dict()["findings"] if x["id"] == f.id)
    assert d["cve_id"] == "CVE-2024-TYPED" and d["fixed_version"] == "8.3.0"
    assert d["cvss"] == d["cvss_score"] == 9.8
    assert d["has_exploit"] is True and d["evidence"]["cve_id"] == "CVE-2024-TYPED"
    assert '"installed_version": "8.1.0"' in JSONReporter(result).to_string()
