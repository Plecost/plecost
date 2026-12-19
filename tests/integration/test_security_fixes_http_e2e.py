"""Security fixes through the real Scanner.run() with respx: probes are anonymous, userinfo never leaks."""
import base64
import json

import httpx
import respx

from plecost.models import ScanOptions
from plecost.modules.webshells.wordlists import WEBSHELL_PATHS_FAST
from plecost.reporters.csv_reporter import to_csv
from plecost.reporters.json_reporter import JSONReporter
from plecost.reporters.sarif import to_sarif
from plecost.scanner import Scanner

WP_HOME = '<html><head><meta name="generator" content="WordPress 6.4.2"/></head></html>'
PASSWORD = "S3cr3tPassw0rd"


async def test_webshell_probes_carry_no_jar_cookie_and_no_user_header_normal_requests_do():
    opts = ScanOptions(
        url="https://example.com",
        modules=["fingerprint", "webshells"],
        headers={"X-Api": "topsecret", "Cookie": "sess=abc"},
    )
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/":
            return httpx.Response(200, text=WP_HOME, headers={"set-cookie": "wordpress_logged_in_x=1; Path=/"})
        return httpx.Response(404)

    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=record)
        await Scanner(opts).run()

    probe_paths = set(WEBSHELL_PATHS_FAST)
    probes = [r for r in seen if r.url.path in probe_paths]
    normal = [r for r in seen if r.url.path not in probe_paths and not r.url.path.startswith("/wp-content/mu-plugins")]
    assert probes, "no webshell probe was sent"
    assert all("x-api" not in r.headers and "cookie" not in r.headers for r in probes)
    assert any(r.headers.get("x-api") == "topsecret" for r in normal)


async def test_userinfo_password_appears_in_no_output_format_and_becomes_basic_auth():
    url = f"https://deploy:{PASSWORD}@staging.example.com"
    expected = "Basic " + base64.b64encode(f"deploy:{PASSWORD}".encode()).decode()
    results = []
    requests: list[httpx.Request] = []

    def forbidden(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(403)

    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=forbidden)  # pre-flight 403: URL goes into evidence
        results.append(await Scanner(ScanOptions(url=url, modules=["fingerprint"])).run())
    # unreachable host: URL goes into ScanResult.errors
    async with respx.mock:
        respx.route(url__regex=r".*").mock(side_effect=httpx.ConnectError("certificate verify failed"))
        results.append(await Scanner(ScanOptions(url=url, modules=["fingerprint"])).run())

    assert requests and all(r.headers["authorization"] == expected for r in requests)
    assert all(r.url.userinfo == b"" for r in requests)
    assert results[0].findings and results[1].errors
    outputs = [
        *(JSONReporter(r).to_string() for r in results),
        to_csv(results),
        json.dumps(to_sarif(results, "test")),
        *(repr(r) for r in results),
    ]
    for out in outputs:
        assert PASSWORD not in out
    assert all(r.url == "https://staging.example.com" for r in results)
