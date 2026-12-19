"""Brute-force resume through the real Scanner.run() with respx."""
import json
import stat
from urllib.parse import parse_qs

import httpx
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

WP_HOME = '<html><head><meta name="generator" content="WordPress 6.4.2"/></head></html>'
USERS = [{"id": 1, "name": "Admin", "slug": "admin", "link": "https://example.com/author/admin/"}]
PASSWORDS = ["w0", "w1", "w2", "w3", "w4", "w5"]
GOOD = "w4"


def _opts(tmp_path, resume) -> ScanOptions:
    wl = tmp_path / "wl.txt"
    wl.write_text("\n".join(PASSWORDS))
    return ScanOptions(
        url="https://example.com",
        modules=["fingerprint", "users", "brute_force"],
        brute_force=True,
        brute_force_wordlist=str(wl),
        brute_force_resume=str(resume),
    )


def _mock(tried: list[str], answer_until: int):
    """Answer the first `answer_until` login attempts, then time out on reads."""
    respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=WP_HOME))
    respx.get(url__regex=r"https://example\.com/wp-json/wp/v2/users.*").mock(
        return_value=httpx.Response(200, json=USERS)
    )

    def login(request: httpx.Request) -> httpx.Response:
        pwd = parse_qs(request.content.decode())["pwd"][0]
        tried.append(pwd)
        if len(tried) > answer_until:
            raise httpx.ReadTimeout("slow", request=request)
        if pwd == GOOD:
            return httpx.Response(302, headers={"set-cookie": "wordpress_logged_in_x=1"})
        return httpx.Response(200, text="bad password")

    respx.post("https://example.com/wp-login.php").mock(side_effect=login)
    respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))


async def test_resume_stops_at_n_then_continues_and_finds_password(tmp_path, monkeypatch):
    monkeypatch.setattr("plecost.modules.brute_force.random.uniform", lambda a, b: 0)
    state_file = tmp_path / "state.json"

    tried1: list[str] = []
    async with respx.mock:
        _mock(tried1, answer_until=3)
        r1 = await Scanner(_opts(tmp_path, state_file)).run()
    assert tried1[:4] == ["w0", "w1", "w2", "w3"]  # 4th is the timeout, not counted
    state = json.loads(state_file.read_text())
    assert state["progress"] == {"wp-login": {"admin": 3}}
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
    assert not any(f.id == "PC-BRU-001" for f in r1.findings)

    tried2: list[str] = []
    async with respx.mock:
        _mock(tried2, answer_until=99)
        r2 = await Scanner(_opts(tmp_path, state_file)).run()
    assert tried2 == ["w3", "w4", "w5"]  # started at N=3
    assert any(f.id == "PC-BRU-001" for f in r2.findings)
    state = json.loads(state_file.read_text())
    assert state["progress"]["wp-login"]["admin"] == 6
    assert GOOD not in state_file.read_text()  # only the masked form is stored
    assert list(tmp_path.glob("*.tmp")) == []  # no temp leftovers


async def test_resume_mismatch_starts_over_and_records_error(tmp_path, monkeypatch):
    monkeypatch.setattr("plecost.modules.brute_force.random.uniform", lambda a, b: 0)
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({
        "schema": 1, "target": "https://other.example", "passwords_sha256": "x",
        "progress": {"wp-login": {"admin": 5}}, "found": {}, "updated_at": "t",
    }))
    tried: list[str] = []
    async with respx.mock:
        _mock(tried, answer_until=99)
        result = await Scanner(_opts(tmp_path, state_file)).run()
    assert tried[0] == "w0"
    assert any(e.module == "brute_force" and "starting over" in e.error for e in result.errors)
