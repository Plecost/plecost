import importlib.util
import io
import json
import zipfile
from pathlib import Path

import httpx
import respx

_spec = importlib.util.spec_from_file_location(
    "rest_namespaces_tool", Path(__file__).resolve().parents[2] / "tools" / "rest_namespaces.py"
)
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_scan_zip_routes_this_namespace_and_caps(tmp_path):
    p = tmp_path / "a.zip"
    p.write_bytes(make_zip({
        "p/a.php": b"<?php register_rest_route( 'acme/v1', '/x', []);",
        "p/b.php": b"<?php $this->namespace = 'acme-pro/v2';",
        "p/c.php": b"<?php register_rest_route($ns, '/x');",
        "p/d.php": b"<?php register_rest_route('/Slash/v3/', '/x');",
        "p/big.php": b"<?php register_rest_route('big/v1', '/x');" + b" " * (tool.MEMBER_CAP + 10),
        "p/e.txt": b"register_rest_route('txt/v1', '/x');",
    }))
    assert tool.scan_zip(p) == {"acme/v1", "acme-pro/v2", "slash/v3"}


def test_scan_zip_prefix(tmp_path):
    p = tmp_path / "a.zip"
    p.write_bytes(make_zip({
        "wordpress/wp-includes/a.php": b"register_rest_route('wp/v2', '/x');",
        "wordpress/wp-content/plugins/akismet/a.php": b"register_rest_route('akismet/v1', '/x');",
    }))
    assert tool.scan_zip(p, "wordpress/wp-includes/") == {"wp/v2"}


@respx.mock
def test_main_end_to_end(tmp_path):
    out = tmp_path / "out.json"
    work = tmp_path / "work"
    link = "https://downloads.wordpress.org/plugin/{}.zip"
    plugins = [
        {"slug": "one", "version": "1.0", "download_link": link.format("one")},
        {"slug": "two", "version": "2.0", "download_link": link.format("two")},
        {"slug": "three", "version": "3.0", "download_link": link.format("three")},
        {"slug": "evil", "version": "9", "download_link": "https://evil.example/e.zip"},
    ]
    respx.get(tool.API_PLUGINS, params={"request[page]": "1"}).mock(
        return_value=httpx.Response(200, json={"plugins": plugins}))
    respx.get(tool.API_PLUGINS, params={"request[page]": "2"}).mock(
        return_value=httpx.Response(200, json={"plugins": []}))
    respx.get(tool.API_CORE).mock(return_value=httpx.Response(200, json={"offers": [{"version": "6.9"}]}))
    respx.get(tool.CORE_ZIP).mock(return_value=httpx.Response(200, content=make_zip({
        "wordpress/wp-includes/rest-api.php": b"register_rest_route('wp/v2', '/x');",
    })))
    respx.get(link.format("one")).mock(return_value=httpx.Response(200, content=make_zip({
        "one/a.php": b"register_rest_route('one/v1', '/x'); register_rest_route('shared/v1', '/y');"
                     b"register_rest_route('wp/v2', '/z');"})))
    respx.get(link.format("two")).mock(return_value=httpx.Response(200, content=make_zip({
        "two/a.php": b"register_rest_route('shared/v1', '/y');"})))
    respx.get(link.format("three")).mock(return_value=httpx.Response(200, content=b"not a zip"))

    argv = ["--top", "10", "--workdir", str(work), "--out", str(out), "--generated", "2026-01-01"]
    assert tool.main(argv) == 0
    first = out.read_bytes()
    doc = json.loads(first)
    assert doc["namespaces"] == {"one/v1": "one"}
    assert doc["plugins"] == {"one": "1.0", "two": "2.0"}
    assert doc["core_version"] == "6.9" and doc["top"] == 10
    assert not list(work.glob("*.zip"))
    assert tool.main(argv) == 0
    assert out.read_bytes() == first
