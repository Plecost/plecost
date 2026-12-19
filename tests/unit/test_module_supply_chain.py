import pytest

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Plugin, ScanOptions
from plecost.modules.supply_chain import (
    SupplyChainModule, _load_entries, _matches, _parse, _validate, compromised_slugs, oracle_probes,
)


def test_parse_tolerates_garbage_and_long_input():
    for bad in ("", "not-a-version", "1." * 100, "9" * 500, "\x00"):
        assert _parse(bad) is None
    assert str(_parse("3.5.1.35")) == "3.5.1.35"


def test_matches_exact_and_range():
    entry = {"versions": ["1.2.3"], "ranges": [["2.0", "2.5"], ["bad", "3.0"]]}
    assert _matches(_parse("1.2.3"), entry)
    assert _matches(_parse("2.0"), entry) and _matches(_parse("2.5"), entry)
    assert not _matches(_parse("2.6"), entry)
    assert not _matches(_parse("1.2.4"), entry)
    assert not _matches(_parse("2.9"), {"versions": [], "ranges": [["bad", "3.0"]]})


def test_data_file_entries_are_well_formed():
    for slug, entries in _load_entries().items():
        for e in entries:
            assert e["slug"] == slug and e["source"].startswith("https://") and e["date"] and e["incident"]
            assert e["accessed"] and all(u.startswith("https://") for u in e["references"])
            assert "rfxn.com" not in e["source"] and e["oracle"]["file"] and e["oracle"]["regex"]
            assert e["versions"] or e["ranges"]
            assert all(_parse(v) for v in e["versions"])


def _entry(**over):
    base = {"slug": "x", "versions": ["1.0"], "ranges": [], "incident": "i", "date": "2026-01-01",
            "source": "https://a.example/", "accessed": "2026-12-19", "references": [],
            "oracle": {"file": "readme.txt", "regex": r"Stable tag: (\S+)"}}
    return {**base, **over}


@pytest.mark.parametrize("bad", [
    {"slug": ""}, {"versions": "1.0"}, {"ranges": [["1"]]}, {"source": "http://a.example/"},
    {"references": ["ftp://x"]}, {"oracle": {"file": "readme.txt"}}, {"oracle": {"file": "r", "regex": "("}},
    {"certainty": "most"}, {"certainty": "some_copies"},
])
def test_validate_rejects_malformed_entries(bad):
    with pytest.raises(ValueError):
        _validate(_entry(**bad))
    assert _validate(_entry())["slug"] == "x"
    assert _validate(_entry(certainty="some_copies", condition="only manual downloads"))["condition"]


def test_probe_list_matches_data_file():
    assert set(compromised_slugs()) == {slug for slug, _f, _r in oracle_probes()}
    assert {"nextend-smart-slider3-pro", "gravityforms"} <= set(compromised_slugs())
    assert "buddyboss-platform" not in compromised_slugs()  # no primary source / no version oracle


@pytest.mark.parametrize(("file", "text", "version"), [
    ("readme.txt", "=== Smart Slider 3 Pro ===\nStable tag: 3.5.1.35\n", "3.5.1.35"),
    ("change_log.txt", "### 2.9.12 | 2025-07-10\n- Fixed.\n### 2.9.11 | 2025-06-26\n", "2.9.12"),
])
def test_oracle_regexes_read_the_installed_version(file, text, version):
    rx = next(rx for _s, f, rx in oracle_probes() if f == file)
    assert rx.search(text).group(1) == version


async def _findings(slug: str, version: str):
    ctx = ScanContext(ScanOptions(url="https://example.com"))
    ctx.plugins.append(Plugin(slug=slug, version=version, latest_version=None, url="", outdated=False, abandoned=False))
    async with PlecostHTTPClient(ctx.opts) as http:
        await SupplyChainModule().run(ctx, http)
    return ctx.findings


async def test_all_copies_is_critical_without_condition():
    (f,) = await _findings("nextend-smart-slider3-pro", "3.5.1.35")
    assert f.severity.value == "CRITICAL" and "condition" not in f.evidence
    assert f.component == "nextend-smart-slider3-pro" and f.references[0].startswith("https://patchstack.com/")


async def test_some_copies_is_high_with_condition():
    (f,) = await _findings("gravityforms", "2.9.12")
    assert f.severity.value == "HIGH" and "manual downloads" in f.evidence["condition"]


@pytest.mark.parametrize(("slug", "version"), [
    ("nextend-smart-slider3-pro", "3.5.1.36"),   # the fixed release
    ("nextend-smart-slider3-pro", "3.5.1.34"),
    ("smart-slider-3", "3.5.1.35"),              # free edition was never compromised
    ("gravityforms", "2.9.13"),
    ("gravityforms", "2.9.11"),
])
async def test_non_compromised_releases_do_not_match(slug, version):
    assert await _findings(slug, version) == []
