"""PC-SUP-001, PC-MAL-001 and PC-REST-004 through a real Scanner.run() with a respx-mocked target."""
from __future__ import annotations

import httpx
import respx

from plecost.models import ScanOptions
from plecost.modules.webshells.detectors.malware_artifacts import ARTIFACTS
from plecost.scanner import Scanner

BASE = "https://wp.test"


def _page(extra: str = "") -> str:
    return '<meta name="generator" content="WordPress 7.2" />' + extra


async def _scan(modules: list[str], **kw):
    return await Scanner(ScanOptions(
        url=BASE, modules=modules, db_url="sqlite+aiosqlite:///:memory:",
        module_options={"plugins": {"wporg_check": "false"}}, **kw)).run()


def _ids(result, fid: str):
    return [f for f in result.findings if f.id == fid]


# ---- A: supply chain versions -------------------------------------------------

def _plugin_page(slug: str, ver: str) -> str:
    return _page(f'<link href="/wp-content/plugins/{slug}/a.css?ver={ver}" />')


_SS3 = "nextend-smart-slider3-pro"


def _readme(ver: str) -> httpx.Response:
    return httpx.Response(200, text=f"=== Smart Slider 3 Pro ===\nStable tag: {ver}\n")


async def test_backdoored_plugin_version_flagged_via_oracle():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_plugin_page(_SS3, "3.5.1.35")))
        m.get(f"{BASE}/wp-content/plugins/{_SS3}/readme.txt").mock(return_value=_readme("3.5.1.35"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "plugins", "supply_chain"])
    (f,) = _ids(result, "PC-SUP-001")
    assert f.severity.value == "CRITICAL"
    assert (f.component, f.component_type, f.installed_version) == (_SS3, "plugin", "3.5.1.35")
    assert f.evidence["source"].startswith("https://")


async def test_ver_query_alone_never_flags_a_premium_entry():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_plugin_page(_SS3, "3.5.1.35")))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "plugins", "supply_chain"])
    assert not _ids(result, "PC-SUP-001")


async def test_clean_garbage_and_unknown_versions_not_flagged():
    for slug, ver in ((_SS3, "3.5.1.36"), (_SS3, "x" * 80), ("gravityforms", "2.9.13"), ("akismet", "3.5.1.35")):
        with respx.mock(assert_all_called=False) as m:
            m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_plugin_page(slug, ver)))
            m.get(f"{BASE}/wp-content/plugins/{slug}/readme.txt").mock(return_value=_readme(ver))
            m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
            result = await _scan(["fingerprint", "plugins", "supply_chain"])
        assert not _ids(result, "PC-SUP-001"), (slug, ver)
        assert not result.errors


# ---- B: malware artifacts -----------------------------------------------------

async def test_artifact_present_flagged_and_others_not():
    hit = "/wp-content/uploads/wp-cache-stats.php"
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.get(BASE + hit).mock(return_value=httpx.Response(200, content=b""))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], deep=True)
    (f,) = _ids(result, "PC-MAL-001")
    assert f.severity.value == "HIGH"
    assert f.evidence["url"] == BASE + hit and f.evidence["method"] == "active"
    assert "Session Manager" in f.evidence["campaign"]


async def test_theme_lure_requires_powershell_content():
    page = _page('<link href="/wp-content/themes/twentyx/style.css?ver=1.0" />')
    for body, expected in (("<textarea>powershell -w hidden</textarea>", 1), ("<p>hello</p>", 0)):
        with respx.mock(assert_all_called=False) as m:
            m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=page))
            m.get(f"{BASE}/wp-content/themes/twentyx/verification.html").mock(
                return_value=httpx.Response(200, text=body, headers={"content-type": "text/html"}))
            m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
            result = await _scan(["fingerprint", "themes", "webshells"])
        assert len(_ids(result, "PC-MAL-001")) == expected


async def test_soft_404_site_yields_no_artifact_findings():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(200, text="<html>Not here</html>"))
        result = await _scan(["fingerprint", "webshells"])
    assert not _ids(result, "PC-MAL-001")


async def test_html_served_for_non_php_artifact_is_ignored():
    # Only the non-PHP artifacts answer 200 with an HTML page (custom error page): no finding.
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        for path, _c, _s in ARTIFACTS:
            if not path.endswith(".php"):
                m.get(BASE + path).mock(return_value=httpx.Response(200, text="<html>oops</html>",
                                                                    headers={"content-type": "text/html"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"])
    assert not _ids(result, "PC-MAL-001")


async def test_dir_soft_404_hides_artifacts_in_that_dir_only():
    # Per-directory soft 404 (e.g. a rewrite rule on /wp-includes/): the global check passes
    # because the root and /wp-content answer 404, yet /wp-includes/* artifacts prove nothing.
    inc, ok = "/wp-includes/class-wp-locale-helper.php", "/wp-content/mu-plugins/session-manager.php"
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.get(url__regex=BASE + r"/wp-includes/plecost-[0-9a-f]+\.php").mock(return_value=httpx.Response(200, content=b""))
        m.get(BASE + inc).mock(return_value=httpx.Response(200, content=b""))
        m.get(BASE + ok).mock(return_value=httpx.Response(200, content=b""))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], deep=True)
    assert [f.evidence["url"] for f in _ids(result, "PC-MAL-001")] == [BASE + ok]


async def test_artifact_behind_redirect_is_not_a_finding():
    hit = "/wp-content/mu-plugins/session-manager.php"
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.get(BASE + hit).mock(return_value=httpx.Response(301, headers={"location": BASE + "/landing"}))
        m.get(f"{BASE}/landing").mock(return_value=httpx.Response(200, text="<html>home</html>"))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], deep=True)
    assert not _ids(result, "PC-MAL-001")


async def test_clean_target_has_zero_artifact_findings():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], deep=True)
    assert not _ids(result, "PC-MAL-001")


async def test_cache_key_served_as_html_is_ignored():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        m.get(f"{BASE}/wp-includes/.cache_key").mock(
            return_value=httpx.Response(200, text="<html>x</html>", headers={"content-type": "text/html; charset=UTF-8"}))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], deep=True)
    assert not _ids(result, "PC-MAL-001")


async def test_passive_only_sends_no_artifact_requests():
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        probe = m.get(BASE + "/wp-content/uploads/wp-cache-stats.php").mock(return_value=httpx.Response(200, content=b""))
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "webshells"], passive_only=True)
    assert not probe.called and not _ids(result, "PC-MAL-001")


# ---- C: REST namespaces --------------------------------------------------------

async def _rest_scan(index: httpx.Response, **kw):
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{BASE}/").mock(return_value=httpx.Response(200, text=_page()))
        idx = m.get(f"{BASE}/wp-json/").mock(return_value=index)
        m.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        result = await _scan(["fingerprint", "rest_api"], **kw)
    return result, idx


async def test_backdoor_namespaces_flagged():
    body = {"namespaces": ["oembed/1.0", "wp/v2", "wp/v3", "morning/v1"]}
    result, idx = await _rest_scan(httpx.Response(200, json=body))
    (f,) = _ids(result, "PC-REST-004")
    assert f.severity.value == "HIGH" and f.evidence["method"] == "active"
    assert "wp/v3" in f.evidence["namespaces"] and "morning/v1" in f.evidence["namespaces"]
    assert idx.call_count == 1


async def test_normal_or_malformed_index_not_flagged():
    for resp in (httpx.Response(200, json={"namespaces": ["oembed/1.0", "wp/v2", "wc/v3"]}),
                 httpx.Response(200, json={"namespaces": "wp/v3"}),
                 httpx.Response(200, json=["wp/v3"]),
                 httpx.Response(200, text="not json"),
                 httpx.Response(404)):
        result, _ = await _rest_scan(resp)
        assert not _ids(result, "PC-REST-004")
        assert not result.errors


async def test_rest_namespace_check_skipped_when_passive_only():
    result, idx = await _rest_scan(httpx.Response(200, json={"namespaces": ["wp/v3"]}), passive_only=True)
    assert not idx.called and not _ids(result, "PC-REST-004")
