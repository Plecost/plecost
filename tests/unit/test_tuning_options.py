"""--plugins/--themes/--plugin-list/--theme-list parsing and ScanOptions validation."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from plecost.cli import app
from plecost.models import ScanOptions
from tests.unit.test_cli_options import _scan, captured  # noqa: F401  (fixture)

runner = CliRunner()


def test_sizes_and_lists_land_in_fields(captured: list[ScanOptions], tmp_path: Path) -> None:  # noqa: F811
    f = tmp_path / "t.txt"
    f.write_text("# comment\ntwentytwenty\n\ntwentyone\n")
    r = _scan("--plugins", "3", "--themes", "0", "--plugin-list", "a, b,a", "--theme-list", f"@{f}")
    assert r.exit_code == 0, r.output
    o = captured[0]
    assert (o.plugin_wordlist_size, o.theme_wordlist_size) == (3, 0)
    assert o.plugin_slugs == ["a", "b"] and o.theme_slugs == ["twentytwenty", "twentyone"]


def test_defaults_are_none(captured: list[ScanOptions]) -> None:  # noqa: F811
    _scan()
    o = captured[0]
    assert o.plugin_slugs is None and o.theme_slugs is None and o.plugin_wordlist_size is None


@pytest.mark.parametrize("args", [
    ["--plugins", "-1"], ["--plugin-list", "ok,../etc"], ["--plugin-list", "@/nonexistent/x.txt"],
    ["--theme-list", "a b"],
])
def test_bad_values_exit_2(args: list[str]) -> None:
    assert _scan(*args).exit_code == 2


def test_library_validates_too() -> None:
    with pytest.raises(ValueError):
        ScanOptions(url="https://t.example", plugin_slugs=["a/../b"])
    with pytest.raises(ValueError):
        ScanOptions(url="https://t.example", plugin_wordlist_size=-1)


def test_new_fields_are_at_the_end() -> None:
    import dataclasses
    names = [f.name for f in dataclasses.fields(ScanOptions)]
    assert names[-2:] == ["plugin_slugs", "theme_slugs"]
    _: Any = None
