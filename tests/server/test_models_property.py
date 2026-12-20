"""Property tests for ScanRequest: validation, JSON round trip and operator-only fields (no Redis)."""
from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from plecost.server.models import MAX_RESPONSE_BYTES_CEILING, MAX_WORDLIST_SIZE, ScanRequest

# app.py maps exactly these to 422 (ValidationError is a ValueError subclass in pydantic 2).
_HANDLED = (ValueError, TypeError, ValidationError)

_PROFILE = settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large]
)

_text = st.text(max_size=40)
_slug = st.one_of(st.from_regex(r"[a-z0-9][a-z0-9_-]{0,20}", fullmatch=True), _text)
_url = st.one_of(
    st.from_regex(r"https?://[a-z0-9.-]{1,20}(:[0-9]{1,5})?(/[a-z0-9_-]{0,10}){0,3}", fullmatch=True),
    st.from_regex(r"https?://[a-z]{1,8}:[a-z]{1,8}@[a-z0-9.-]{1,15}/", fullmatch=True),
    _text,
)
_header_name = st.one_of(st.from_regex(r"[A-Za-z][A-Za-z0-9-]{0,15}", fullmatch=True), _text)
_header_val = st.one_of(st.from_regex(r"[ -~]{0,30}", fullmatch=True), _text)


def _bounded_int(lo: int, hi: int) -> st.SearchStrategy[int]:
    return st.one_of(st.integers(lo, hi), st.sampled_from([lo - 1, lo, hi, hi + 1]))


_pos_float = st.floats(allow_nan=False, allow_infinity=False, min_value=-10, max_value=1e6)
_FIELDS: dict[str, st.SearchStrategy[object]] = {
    "url": _url,
    "concurrency": _bounded_int(1, 50),
    "timeout": _bounded_int(1, 120),
    "modules": st.none() | st.lists(_text, max_size=5),
    "skip_modules": st.lists(_text, max_size=5),
    "credentials": st.none() | st.tuples(_text, _text),
    "stealth": st.booleans(),
    "aggressive": st.booleans(),
    "user_agent": st.text(max_size=520),
    "random_user_agent": st.booleans(),
    "verify_ssl": st.booleans(),
    "force": st.booleans(),
    "deep": st.booleans(),
    "module_options": st.dictionaries(_text, st.dictionaries(_text, _text, max_size=3), max_size=3),
    "brute_force": st.booleans(),
    "brute_force_combine": st.booleans(),
    "brute_force_use_defaults": st.booleans(),
    "require_cve_db": st.booleans(),
    "total_timeout": st.none() | _pos_float,
    "module_timeout": st.none() | _pos_float,
    "passive_only": st.booleans(),
    "max_response_bytes": _bounded_int(1, MAX_RESPONSE_BYTES_CEILING),
    "plugin_wordlist_size": st.none() | _bounded_int(0, MAX_WORDLIST_SIZE),
    "theme_wordlist_size": st.none() | _bounded_int(0, MAX_WORDLIST_SIZE),
    "max_evidence_chars": st.none() | _bounded_int(1, 100_000),
    "headers": st.dictionaries(_header_name, _header_val, max_size=4),
    "rate_limit": st.none() | _pos_float,
    "scope": st.lists(_text, max_size=5),
    "follow_redirects": st.booleans(),
    "brute_force_xmlrpc_multicall": st.booleans(),
    "plugin_slugs": st.none() | st.lists(_slug, max_size=5),
    "theme_slugs": st.none() | st.lists(_slug, max_size=5),
    "brute_force_passwords": st.none() | st.lists(st.text(max_size=260), max_size=5),
    "brute_force_resume_enabled": st.booleans(),
}


@st.composite
def payloads(draw: st.DrawFn) -> dict[str, object]:
    """url always present; every other field is included or omitted at random."""
    out: dict[str, object] = {"url": draw(_FIELDS["url"])}
    for name, strat in _FIELDS.items():
        if name != "url" and draw(st.booleans()):
            out[name] = draw(strat)
    return out


@st.composite
def valid_requests(draw: st.DrawFn) -> ScanRequest:
    payload = draw(payloads())
    try:
        return ScanRequest.model_validate(payload)
    except ValidationError:
        req: ScanRequest = draw(st.nothing())
        return req


_operator = st.none() | st.text(min_size=1, max_size=40)


@_PROFILE
@given(payloads(), _operator, st.booleans(), _operator, _operator, _operator)
def test_only_documented_errors_escape(
    payload: dict[str, object], db_url: str | None, allow: bool, proxy: str | None, wl: str | None, resume: str | None
) -> None:
    try:
        req = ScanRequest.model_validate(payload)
    except ValidationError:
        return
    try:
        req.to_scan_options(
            db_url=db_url, allow_private_networks=allow, proxy=proxy, brute_force_wordlist=wl, brute_force_resume=resume
        )
    except _HANDLED:
        pass


@_PROFILE
@given(valid_requests())
def test_json_round_trip(req: ScanRequest) -> None:
    assert ScanRequest.model_validate_json(req.model_dump_json()) == req


@_PROFILE
@given(valid_requests(), _operator, st.booleans(), _operator, _operator, _operator)
def test_operator_fields_not_client_settable(
    req: ScanRequest, db_url: str | None, allow: bool, proxy: str | None, wl: str | None, resume: str | None
) -> None:
    try:
        opts = req.to_scan_options(
            db_url=db_url, allow_private_networks=allow, proxy=proxy, brute_force_wordlist=wl, brute_force_resume=resume
        )
    except _HANDLED:
        return
    assert opts.db_url == db_url
    assert opts.allow_private_networks is allow
    assert opts.proxy == proxy
    assert opts.brute_force_wordlist == wl
    assert opts.brute_force_resume == resume


def test_client_cannot_send_operator_fields() -> None:
    for name in ("db_url", "allow_private_networks", "proxy", "brute_force_wordlist", "brute_force_resume"):
        try:
            ScanRequest.model_validate({"url": "http://a.test", name: "x"})
        except ValidationError:
            continue
        raise AssertionError(f"{name} accepted from the client")
