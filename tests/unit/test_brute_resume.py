"""Unit tests for brute-force resume, retries, multicall and the xmlrpc fixes (PC-E)."""
import asyncio
import json
import stat

import httpx
import pytest
import respx
from tenacity import wait_none

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import ScanOptions, User
from plecost.modules import brute_force as bf
from plecost.modules.brute import BruteModule
from plecost.modules.brute.attackers.xmlrpc import XMLRPCAttacker, _multicall_results
from plecost.modules.brute.resume import ResumeState, load_state, open_resume, passwords_digest, save_state

XMLRPC = "https://example.com/xmlrpc.php"
OK_XML = "<methodResponse><params/></methodResponse>"
FAULT_XML = "<methodResponse><fault/></methodResponse>"


def _ctx(tmp_path=None, **kw) -> ScanContext:
    if tmp_path is not None:
        kw["brute_force_resume"] = str(tmp_path / "state.json")
    ctx = ScanContext(ScanOptions(url="https://example.com", brute_force=True, **kw))
    ctx.is_wordpress = True
    ctx.xmlrpc_accessible = True
    ctx.add_user(User(id=1, username="admin", display_name="A", source="rest_api"))
    return ctx


@pytest.fixture(autouse=True)
def fast_retries(monkeypatch):
    real = bf.make_retrying

    def factory():
        r = real()
        r.wait = wait_none()
        return r

    monkeypatch.setattr(bf, "make_retrying", factory)


# --- resume.py ---------------------------------------------------------

def test_save_load_roundtrip_mode_and_no_leftovers(tmp_path):
    path = tmp_path / "s.json"
    st = ResumeState("https://x", passwords_digest(["a", "b"]), {"xmlrpc": {"admin": 2}}, {"xmlrpc": [("admin", "a***b")]})
    save_state(path, st)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [path]
    back = load_state(path, "https://x", passwords_digest(["a", "b"]))
    assert back is not None and back.progress == st.progress and back.found == st.found


def test_load_state_mismatch_or_garbage_is_none(tmp_path):
    path = tmp_path / "s.json"
    save_state(path, ResumeState("https://x", "h"))
    assert load_state(path, "https://y", "h") is None
    assert load_state(path, "https://x", "other") is None
    path.write_text("not json")
    assert load_state(path, "https://x", "h") is None
    assert load_state(tmp_path / "missing.json", "https://x", "h") is None


def test_open_resume_is_shared_and_off_without_option(tmp_path):
    assert open_resume(_ctx(), ["a"]) is None
    ctx = _ctx(tmp_path)
    first = open_resume(ctx, ["a"])
    assert first is not None and open_resume(ctx, ["a"]) is first
    assert open_resume(ctx, ["different"]) is None  # never overwrite the shared state


def test_done_flushes_every_n(tmp_path):
    st = ResumeState("t", "h", path=tmp_path / "s.json")
    for i in range(9):
        st.done("v", "u", i + 1)
    assert not st.path.exists()
    st.done("v", "u", 10)
    assert json.loads(st.path.read_text())["progress"] == {"v": {"u": 10}}


# --- cancellation flushes the counter -----------------------------------

async def test_cancel_mid_attack_flushes_counter_xmlrpc(tmp_path):
    ctx = _ctx(tmp_path)
    passwords = [f"p{i}" for i in range(30)]
    seen = {"n": 0}
    gate = asyncio.Event()

    async def slow(request):
        seen["n"] += 1
        if seen["n"] > 3:
            gate.set()
            await asyncio.sleep(60)
        return httpx.Response(200, text=FAULT_XML)

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=slow)
        async with PlecostHTTPClient(ctx.opts) as http:
            task = asyncio.create_task(XMLRPCAttacker().attack(ctx, http, ["admin"], passwords))
            await asyncio.wait_for(gate.wait(), 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
    # 3 answered attempts < FLUSH_EVERY: only the finally-flush can have written them
    assert json.loads((tmp_path / "state.json").read_text())["progress"] == {"xmlrpc": {"admin": 3}}


async def test_xmlrpc_resumes_from_counter_and_skips_nothing(tmp_path):
    ctx = _ctx(tmp_path)
    passwords = ["a", "b", "c", "d"]
    save_state(tmp_path / "state.json", ResumeState(ctx.url, passwords_digest(passwords), {"xmlrpc": {"admin": 2}}))
    bodies: list[str] = []

    def handler(request):
        bodies.append(request.content.decode())
        return httpx.Response(200, text=OK_XML if "<string>d</string>" in bodies[-1] else FAULT_XML)

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=handler)
        async with PlecostHTTPClient(ctx.opts) as http:
            findings = await XMLRPCAttacker().attack(ctx, http, ["admin"], passwords)
    assert len(bodies) == 2 and "<string>c</string>" in bodies[0]
    assert [f.id for f in findings] == ["PC-BRUTE-001"]


# --- retries -------------------------------------------------------------

async def test_connect_errors_are_retried_then_rate_limit_path():
    ctx = _ctx()
    calls = {"n": 0}

    def boom(request):
        calls["n"] += 1
        raise httpx.ConnectError("down", request=request)

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=boom)
        async with PlecostHTTPClient(ctx.opts) as http:
            findings = await XMLRPCAttacker().attack(ctx, http, ["admin"], ["a", "b", "c", "d"])
    assert calls["n"] == 9  # 3 passwords x 3 tries, then rate-limited
    assert [f.id for f in findings] == ["PC-BRUTE-004"]  # not "wrong password"


@pytest.mark.parametrize("exc", [httpx.ReadTimeout, httpx.ConnectTimeout])
async def test_only_connect_timeout_is_retried(exc):
    ctx = _ctx()
    calls = {"n": 0}

    def boom(request):
        calls["n"] += 1
        raise exc("t", request=request)

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=boom)
        async with PlecostHTTPClient(ctx.opts) as http:
            await XMLRPCAttacker().attack(ctx, http, ["admin"], ["a"])
    assert calls["n"] == (3 if exc is httpx.ConnectTimeout else 1)


async def test_429_is_not_retried():
    ctx = _ctx()
    async with respx.mock:
        route = respx.post(XMLRPC).mock(return_value=httpx.Response(429))
        async with PlecostHTTPClient(ctx.opts) as http:
            await XMLRPCAttacker().attack(ctx, http, ["admin"], ["a", "b", "c", "d"])
    assert route.call_count == 3  # one call per password up to the threshold, no retries


# --- multicall, escaping, shared wordlist --------------------------------

def _multicall_ok(flags: list[bool]) -> str:
    def item(ok: bool) -> str:
        if ok:
            return "<value><array><data><value><array><data/></array></value></data></array></value>"
        return "<value><struct><member><name>faultCode</name><value><int>403</int></value></member></struct></value>"

    return "<methodResponse><params><param><value><array><data>" + "".join(item(f) for f in flags) + "</data></array></value></param></params></methodResponse>"


def test_multicall_results_parsing_and_cap():
    assert _multicall_results(_multicall_ok([False, True]).encode(), 2) == [False, True]
    assert _multicall_results(_multicall_ok([True]).encode(), 2) is None
    assert _multicall_results(b"x" * 1_048_576, 1) is None
    assert _multicall_results(b"<broken", 1) is None


async def test_multicall_batches_of_20_on_wp_43():
    ctx = _ctx(brute_force_xmlrpc_multicall=True)
    ctx.wordpress_version = "4.3"
    passwords = [f"p{i}" for i in range(45)]
    sizes: list[int] = []

    def handler(request):
        n = request.content.decode().count("wp.getUsersBlogs")
        sizes.append(n)
        return httpx.Response(200, text=_multicall_ok([n == 5 and i == 2 for i in range(n)]))

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=handler)
        async with PlecostHTTPClient(ctx.opts) as http:
            findings = await XMLRPCAttacker().attack(ctx, http, ["admin"], passwords)
    assert sizes == [20, 20, 5]
    assert [f.id for f in findings] == ["PC-BRUTE-001"] and "p42" not in findings[0].evidence["credentials"]
    assert ctx.errors == []


@pytest.mark.parametrize("version", ["6.6", None, "4.4"])
async def test_multicall_falls_back_with_scan_error(version):
    ctx = _ctx(brute_force_xmlrpc_multicall=True)
    ctx.wordpress_version = version
    async with respx.mock:
        route = respx.post(XMLRPC).mock(return_value=httpx.Response(200, text=FAULT_XML))
        async with PlecostHTTPClient(ctx.opts) as http:
            await XMLRPCAttacker().attack(ctx, http, ["admin"], ["a", "b"])
    assert route.call_count == 2 and "system.multicall" not in route.calls[0].request.content.decode()
    assert any("multicall" in e.error for e in ctx.errors)


async def test_xmlrpc_payload_is_xml_escaped():
    ctx = _ctx()
    async with respx.mock:
        route = respx.post(XMLRPC).mock(return_value=httpx.Response(200, text=FAULT_XML))
        async with PlecostHTTPClient(ctx.opts) as http:
            await XMLRPCAttacker().attack(ctx, http, ["ad<min"], ["a&b</string>"])
    body = route.calls[0].request.content.decode()
    assert "ad&lt;min" in body and "a&amp;b&lt;/string&gt;" in body


async def test_brute_module_uses_external_wordlist_and_sorted_users(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("zeta\nomega\n")
    ctx = _ctx(brute_force_wordlist=str(wl))
    ctx.add_user(User(id=2, username="bob", display_name="B", source="rest_api"))
    bodies: list[str] = []

    def handler(request):
        bodies.append(request.content.decode())
        return httpx.Response(200, text=FAULT_XML)

    async with respx.mock:
        respx.post(XMLRPC).mock(side_effect=handler)
        async with PlecostHTTPClient(ctx.opts) as http:
            await BruteModule().run(ctx, http)
    assert len(bodies) == 4
    assert ["admin" in b for b in bodies] == [True, True, False, False]  # sorted: admin before bob
    assert "<string>zeta</string>" in bodies[0] and "<string>omega</string>" in bodies[1]


async def test_both_modules_share_one_state(tmp_path, monkeypatch):
    monkeypatch.setattr(bf.random, "uniform", lambda a, b: 0)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\nb\n")
    ctx = _ctx(tmp_path, brute_force_wordlist=str(wl))
    async with respx.mock:
        respx.post(XMLRPC).mock(return_value=httpx.Response(200, text=FAULT_XML))
        respx.post("https://example.com/wp-login.php").mock(return_value=httpx.Response(200, text="bad"))
        respx.get("https://example.com/wp-login.php").mock(return_value=httpx.Response(200, text=""))
        async with PlecostHTTPClient(ctx.opts) as http:
            await asyncio.gather(bf.BruteForceModule().run(ctx, http), BruteModule().run(ctx, http))
    assert json.loads((tmp_path / "state.json").read_text())["progress"] == {
        "wp-login": {"admin": 2}, "xmlrpc": {"admin": 2},
    }
