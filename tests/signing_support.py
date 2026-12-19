"""Shared helpers to serve a signed index in tests (test key from tests/fixtures/signing_vector.json)."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

VECTOR = json.loads((Path(__file__).parent / "fixtures" / "signing_vector.json").read_text())
TEST_KEY_ID: str = VECTOR["key_id"]
TEST_PUBLIC_KEY = base64.b64decode(VECTOR["public_key_b64"])
_PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTOR["seed_hex"]))


def sign_index(index: bytes, key_id: str = TEST_KEY_ID) -> bytes:
    """Return the index.json.sig document for `index`, signed with the test key."""
    sig = _PRIVATE.sign(b"plecost-index-v1\n" + index)
    doc = {"format": "plecost-index-sig/1",
           "signatures": [{"alg": "ed25519", "key_id": key_id, "sig": base64.b64encode(sig).decode()}]}
    return json.dumps(doc).encode()


def use_test_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Trust only the test key and make the index re-fetch delay instant."""
    from plecost.database import downloader, signing

    monkeypatch.setattr(signing, "TRUSTED_INDEX_KEYS", {TEST_KEY_ID: TEST_PUBLIC_KEY})
    monkeypatch.setattr(downloader, "REFETCH_DELAY", 0.0)


def make_index(full: bytes, patches: list[dict[str, str]], generated_at: str = "2026-12-20T03:17:41Z") -> bytes:
    """A schema-2 index.json whose full.sha256 matches `full`."""
    import hashlib

    from plecost.database import downloader

    doc = {"schema": 2, "generated_at": generated_at,
           "full": {"url": downloader.FULL_JSON_URL, "sha256": hashlib.sha256(full).hexdigest(),
                    "date": "2026-01-01", "records": 1},
           "patches": patches}
    return json.dumps(doc).encode()


def mock_index_routes(router: respx.MockRouter, index: bytes, sig: bytes | None = None) -> None:
    """Serve index.checksum, index.json and index.json.sig (signed with the test key unless `sig` is given)."""
    import hashlib

    from plecost.database import downloader as dl

    router.get(dl.INDEX_CHECKSUM_URL).mock(return_value=httpx.Response(200, text=hashlib.sha256(index).hexdigest()))
    router.get(dl.INDEX_URL).mock(return_value=httpx.Response(200, content=index))
    router.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(200, content=sig if sig is not None else sign_index(index)))
