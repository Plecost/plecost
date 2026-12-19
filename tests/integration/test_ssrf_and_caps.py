"""Real Scanner.run(): SSRF guard on redirect hops, capped redirect bodies, ssl_tls on the shared client."""
from __future__ import annotations

import httpx
import pytest
import respx

from plecost.models import ScanOptions
from plecost.scanner import Scanner

WP = '<meta name="generator" content="WordPress 6.4.2"/>'


def _opts(**kw) -> ScanOptions:
    return ScanOptions(url="https://example.com", modules=["fingerprint"], db_url="sqlite+aiosqlite:///nonexistent.db", **kw)


@pytest.mark.parametrize("target", ["http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data"])
async def test_redirect_to_private_blocked_and_recorded(target):
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(302, headers={"location": target}))
        inner = respx.route(url__regex=r"http://(127\.0\.0\.1|169\.254\.169\.254)/.*").mock(
            return_value=httpx.Response(200, text="secret"))
        result = await Scanner(_opts(allow_private_networks=False, force=True)).run()
    assert not inner.called
    assert any(e.kind == "blocked" and "not a public address" in e.error for e in result.errors), result.errors


async def test_redirect_to_private_allowed_when_enabled():
    async with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(302, headers={"location": "http://127.0.0.1/"}))
        inner = respx.get("http://127.0.0.1/").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(_opts()).run()
    assert inner.called
    assert not any("not a public address" in e.error for e in result.errors)


async def test_huge_redirect_body_capped_and_followed():
    class Huge(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("redirect body must not be read")
            yield b""  # pragma: no cover

    async with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(302, headers={"location": "https://example.com/home"}, stream=Huge()))
        final = respx.get("https://example.com/home").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(_opts()).run()
    assert final.called and result.is_wordpress


async def test_ssl_tls_requests_go_through_shared_client():
    opts = ScanOptions(url="https://example.com", modules=["fingerprint", "ssl_tls"], db_url="sqlite+aiosqlite:///nonexistent.db")
    async with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=WP))
        plain = respx.get("http://example.com/").mock(return_value=httpx.Response(200, text="no redirect"))
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(200, text=WP))
        result = await Scanner(opts).run()
    assert plain.called
    assert any(f.id == "PC-SSL-001" for f in result.findings)


# ---- connect-time guard against real sockets (no respx) ----

import asyncio  # noqa: E402
import datetime  # noqa: E402
import ssl  # noqa: E402
from collections.abc import AsyncIterator  # noqa: E402
from pathlib import Path  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from plecost.engine import http_client  # noqa: E402
from plecost.engine.http_client import BlockedDestinationError, PlecostHTTPClient  # noqa: E402

HOST = "wp.example.test"
_PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


@pytest.fixture(autouse=True)
def _no_env_proxy(monkeypatch):
    for k in _PROXY_ENV:
        monkeypatch.delenv(k, raising=False)


class _Server:
    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.connections = 0
        self.sni: list[str | None] = []
        self.port = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            for line in head.decode("latin-1").split("\r\n"):
                if line.lower().startswith("host:"):
                    self.hosts.append(line.split(":", 1)[1].strip())
            body = WP.encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()


@pytest.fixture
async def server() -> AsyncIterator[_Server]:
    s = _Server()
    srv = await asyncio.start_server(s.handle, "127.0.0.1", 0)
    s.port = srv.sockets[0].getsockname()[1]
    try:
        yield s
    finally:
        srv.close()
        await srv.wait_closed()


def _patch_dns(monkeypatch: pytest.MonkeyPatch, answers: list[list[str]], public: bool | None = None) -> None:
    async def resolve(host: str, port: int, timeout: float | None) -> list[str]:
        return answers.pop(0) if len(answers) > 1 else answers[0]

    monkeypatch.setattr(http_client, "_resolve", resolve)
    if public is not None:
        monkeypatch.setattr(http_client, "_is_public", lambda a: public)


def _guarded_opts(port: int, **kw) -> ScanOptions:
    return ScanOptions(url=f"http://{HOST}:{port}", modules=["fingerprint"],
                       db_url="sqlite+aiosqlite:///nonexistent.db", allow_private_networks=False, **kw)


async def test_guard_connects_to_vetted_ip_and_keeps_host_header(server, monkeypatch):
    _patch_dns(monkeypatch, [["127.0.0.1"]], public=True)
    result = await Scanner(_guarded_opts(server.port)).run()
    assert result.is_wordpress
    assert server.hosts and all(h == f"{HOST}:{server.port}" for h in server.hosts)


async def test_guard_refuses_private_resolution_before_any_connection(server, monkeypatch):
    _patch_dns(monkeypatch, [["127.0.0.1"]])
    result = await Scanner(_guarded_opts(server.port)).run()
    assert server.connections == 0
    assert any(e.module == "pre-flight" and e.kind == "blocked" for e in result.errors), result.errors
    assert result.coverage == {} and result.findings == []
    assert result.blocked is False  # blocked means HTTP 403 only


async def test_private_redirect_hop_by_name_blocked(monkeypatch):
    # first hop public (patched to the local server), second hop resolves private
    calls: list[str] = []

    async def resolve(host: str, port: int, timeout: float | None) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"] if host == HOST else ["169.254.169.254"]

    monkeypatch.setattr(http_client, "_resolve", resolve)
    monkeypatch.setattr(http_client, "_is_public", lambda a: a == "127.0.0.1")

    async def handle302(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://evil.test/meta\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    srv = await asyncio.start_server(handle302, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        async with PlecostHTTPClient(_guarded_opts(port)) as c:
            with pytest.raises(BlockedDestinationError):
                await c.get(f"http://{HOST}:{port}/")
            assert "evil.test" in c.blocked
    finally:
        srv.close()
        await srv.wait_closed()
    assert calls == [HOST, "evil.test"]


async def test_rebinding_new_connection_is_revetted(server, monkeypatch):
    # server closes after each response, so request 2 must open (and resolve) again
    _patch_dns(monkeypatch, [["127.0.0.1"], ["10.0.0.1"]])
    monkeypatch.setattr(http_client, "_is_public", lambda a: a == "127.0.0.1")
    async with PlecostHTTPClient(_guarded_opts(server.port)) as c:
        assert (await c.get(f"http://{HOST}:{server.port}/")).status_code == 200
        with pytest.raises(BlockedDestinationError):
            await c.get(f"http://{HOST}:{server.port}/")
    assert server.connections == 1


def _cert(tmp_path: Path, name: str, cn: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    crt, k = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    return crt, k


async def _tls_server(srv: _Server, crt: Path, key: Path) -> asyncio.Server:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)

    def on_sni(sock, name, c):
        srv.sni.append(name)

    ctx.sni_callback = on_sni
    server = await asyncio.start_server(srv.handle, "127.0.0.1", 0, ssl=ctx)
    srv.port = server.sockets[0].getsockname()[1]
    return server


async def test_tls_sni_is_hostname_not_ip(tmp_path, monkeypatch):
    srv = _Server()
    crt, key = _cert(tmp_path, "a", HOST)
    server = await _tls_server(srv, crt, key)
    _patch_dns(monkeypatch, [["127.0.0.1"]], public=True)
    try:
        async with PlecostHTTPClient(_guarded_opts(srv.port, verify_ssl=False)) as c:
            assert (await c.get(f"https://{HOST}:{srv.port}/")).status_code == 200
    finally:
        server.close()
        await server.wait_closed()
    assert srv.sni == [HOST]


async def test_tls_verification_follows_hostname_not_ip(tmp_path, monkeypatch):
    _patch_dns(monkeypatch, [["127.0.0.1"]], public=True)
    good_crt, good_key = _cert(tmp_path, "good", HOST)
    bad_crt, bad_key = _cert(tmp_path, "bad", "other.example.test")
    monkeypatch.setenv("SSL_CERT_FILE", str(good_crt))
    srv = _Server()
    server = await _tls_server(srv, good_crt, good_key)
    try:
        async with PlecostHTTPClient(_guarded_opts(srv.port, verify_ssl=True)) as c:
            assert (await c.get(f"https://{HOST}:{srv.port}/")).status_code == 200
    finally:
        server.close()
        await server.wait_closed()
    # trusted CA, but the certificate names another host: must fail
    monkeypatch.setenv("SSL_CERT_FILE", str(bad_crt))
    srv2 = _Server()
    server2 = await _tls_server(srv2, bad_crt, bad_key)
    try:
        async with PlecostHTTPClient(_guarded_opts(srv2.port, verify_ssl=True)) as c:
            with pytest.raises(httpx.ConnectError):
                await c.get(f"https://{HOST}:{srv2.port}/")
    finally:
        server2.close()
        await server2.wait_closed()
