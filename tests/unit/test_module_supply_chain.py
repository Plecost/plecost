from plecost.modules.supply_chain import _load_entries, _matches, _parse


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
            assert e["versions"] or e["ranges"]
            assert all(_parse(v) for v in e["versions"])
