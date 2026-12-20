import dataclasses
from typing import Final

import pytest
from pydantic import ValidationError

from plecost.models import ScanOptions
from plecost.server.models import ScanRequest

EXCLUDED: Final = {
    "db_url", "output", "http_auth_header", "allow_private_networks", "proxy",
    "brute_force_wordlist", "brute_force_resume", "user", "password",
}
API_ONLY: Final = {"brute_force_passwords", "brute_force_resume_enabled"}


def _req(**kw: object) -> ScanRequest:
    # model_validate: mypy does not see the positional Field(default) as a default
    return ScanRequest.model_validate(kw)


def test_fields_match_scan_options() -> None:
    opts = {f.name for f in dataclasses.fields(ScanOptions)}
    assert set(ScanRequest.model_fields) == (opts - EXCLUDED) | API_ONLY


def test_defaults_match_scan_options() -> None:
    req = _req(url="http://a.test")
    opts = ScanOptions(url="http://a.test")
    for name in set(ScanRequest.model_fields) - API_ONLY - {"url"}:
        assert getattr(req, name) == getattr(opts, name), name


@pytest.mark.parametrize(
    "bad",
    [
        {"url": "ftp://a.test"}, {"url": "file:///etc/passwd"}, {"concurrency": 0}, {"concurrency": 51},
        {"timeout": 0}, {"timeout": 121}, {"rate_limit": 101}, {"rate_limit": 0},
        {"max_response_bytes": 16 * 1024 * 1024 + 1}, {"max_response_bytes": None},
        {"plugin_wordlist_size": 10_001}, {"theme_wordlist_size": -1},
        {"module_options": {"m": {"k": 1}}}, {"brute_force_passwords": ["x"] * 10_001},
        {"brute_force_passwords": ["x" * 257]},
        {"proxy": "http://p"}, {"db_url": "x"}, {"allow_private_networks": False},
        {"http_auth_header": "Basic x"}, {"brute_force_wordlist": "/etc/passwd"}, {"output": "/x"},
    ],
)
def test_bounds_reject(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ScanRequest.model_validate({"url": "http://a.test", **bad})


def test_bounds_accept_edges() -> None:
    _req(
        url="https://a.test", concurrency=50, timeout=120, rate_limit=100,
        max_response_bytes=16 * 1024 * 1024, brute_force_passwords=["x" * 256] * 10_000,
    )


def test_round_trip() -> None:
    req = _req(
        url="http://a.test", concurrency=7, credentials=("u", "p"), headers={"X-A": "1"},
        module_options={"m": {"k": "v"}}, deep=True, plugin_slugs=["akismet"],
    )
    opts = req.to_scan_options(
        db_url="sqlite:///x.db", allow_private_networks=False, proxy="http://p:1",
        brute_force_wordlist="/tmp/w", brute_force_resume="/tmp/r.json",
    )
    assert (opts.concurrency, opts.credentials, opts.deep) == (7, ("u", "p"), True)
    assert opts.headers == {"X-A": "1"} and opts.module_options == {"m": {"k": "v"}}
    assert opts.plugin_slugs == ["akismet"]
    assert (opts.db_url, opts.allow_private_networks, opts.proxy) == ("sqlite:///x.db", False, "http://p:1")
    assert (opts.brute_force_wordlist, opts.brute_force_resume) == ("/tmp/w", "/tmp/r.json")
    assert opts.output is None and opts.http_auth_header is None


def _opts(req: ScanRequest) -> ScanOptions:
    return req.to_scan_options(
        db_url=None, allow_private_networks=True, proxy=None, brute_force_wordlist=None, brute_force_resume=None
    )


def test_invalid_header_raises_from_scan_options() -> None:
    with pytest.raises(ValueError):
        _opts(_req(url="http://a.test", headers={"Bad\nName": "x"}))


def test_invalid_slug_raises_from_scan_options() -> None:
    with pytest.raises(ValueError):
        _opts(_req(url="http://a.test", plugin_slugs=["../etc"]))
