from __future__ import annotations

import hashlib
import json

import pytest
import httpx
import respx

from tests.signing_support import sign_index, use_test_key
from plecost.database.downloader import (
    INDEX_CHECKSUM_URL,
    INDEX_URL,
    FULL_JSON_URL,
    INDEX_SIG_URL,
    fetch_remote_index_checksum,
    fetch_index,
    download_full_json,
    download_patch,
)

FAKE_INDEX = {
    "generated_at": "2026-04-12T02:00:00Z",
    "full": {
        "url": FULL_JSON_URL,
        "sha256": "abc123",
    },
    "patches": [
        {
            "date": "2026-04-11",
            "url": "https://github.com/Plecost/plecost-db/releases/download/db-patches/patch-2026-04-11.json",
            "sha256": "def456",
        }
    ],
}

FAKE_PATCH = {
    "date": "2026-04-11",
    "source": "nvd",
    "upsert": [{"cve_id": "CVE-2024-1234", "software_type": "plugin", "slug": "woocommerce"}],
    "delete": [],
}


# --- New JSON patch system tests ---

@respx.mock
async def test_fetch_remote_index_checksum():
    expected = "abc123def456"
    respx.get(INDEX_CHECKSUM_URL).mock(
        return_value=httpx.Response(200, content=expected.encode())
    )

    result = await fetch_remote_index_checksum()

    assert result == expected


@respx.mock
async def test_fetch_index_returns_parsed_json(monkeypatch):
    use_test_key(monkeypatch)
    payload = json.dumps(FAKE_INDEX).encode()
    checksum = hashlib.sha256(payload).hexdigest()

    respx.get(INDEX_CHECKSUM_URL).mock(
        return_value=httpx.Response(200, content=checksum.encode())
    )
    respx.get(INDEX_URL).mock(
        return_value=httpx.Response(200, content=payload)
    )
    respx.get(INDEX_SIG_URL).mock(return_value=httpx.Response(200, content=sign_index(payload)))

    result = await fetch_index()

    assert result["generated_at"] == "2026-04-12T02:00:00Z"
    assert len(result["patches"]) == 1  # type: ignore[arg-type]


@respx.mock
async def test_download_full_json_verifies_sha256(tmp_path):
    content = json.dumps({"upsert": [], "delete": []}).encode()
    sha256 = hashlib.sha256(content).hexdigest()
    dest = tmp_path / "full.json"

    respx.get(FULL_JSON_URL).mock(
        return_value=httpx.Response(200, content=content)
    )

    await download_full_json(dest, sha256)

    assert dest.exists()
    assert json.loads(dest.read_bytes()) == {"upsert": [], "delete": []}


@respx.mock
async def test_download_full_json_sha256_mismatch_raises(tmp_path):
    content = json.dumps({"upsert": [], "delete": []}).encode()
    dest = tmp_path / "full.json"

    route = respx.get(FULL_JSON_URL).mock(
        return_value=httpx.Response(200, content=content)
    )

    with pytest.raises(ValueError, match="SHA256 mismatch"):
        await download_full_json(dest, "0" * 64)

    assert not dest.exists()
    assert route.call_count == 1  # checked once, no internal retry


@respx.mock
async def test_download_patch_verifies_sha256():
    content = json.dumps(FAKE_PATCH).encode()
    sha256 = hashlib.sha256(content).hexdigest()
    patch_url = "https://github.com/Plecost/plecost-db/releases/download/db-patches/patch-2026-04-11.json"

    respx.get(patch_url).mock(
        return_value=httpx.Response(200, content=content)
    )

    result = await download_patch(patch_url, sha256)

    assert result["date"] == "2026-04-11"
    assert len(result["upsert"]) == 1  # type: ignore[arg-type]


@respx.mock
async def test_download_patch_sha256_mismatch_raises():
    content = json.dumps(FAKE_PATCH).encode()
    patch_url = "https://github.com/Plecost/plecost-db/releases/download/db-patches/patch-2026-04-11.json"

    respx.get(patch_url).mock(
        return_value=httpx.Response(200, content=content)
    )

    with pytest.raises(ValueError, match="SHA256 mismatch"):
        await download_patch(patch_url, "wrongchecksum")
