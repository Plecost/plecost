"""Ed25519 index signature verification (plecost.database.signing) and its use in fetch_index."""
from __future__ import annotations

import base64
import json

import httpx
import pytest
import respx

from plecost.database import downloader as dl
from plecost.database import signing
from plecost.database.signing import IndexSignatureError, key_id, verify_index_signature
from tests.signing_support import TEST_KEY_ID, TEST_PUBLIC_KEY, VECTOR, mock_index_routes, sign_index, use_test_key

INDEX = VECTOR["index"].encode()
KEYS = {TEST_KEY_ID: TEST_PUBLIC_KEY}
SIG = json.dumps(VECTOR["sig_file"]).encode()


def test_production_key_is_embedded_and_consistent():
    """Unmonkeypatched: the real trusted keys are non-empty and every id is sha256(raw)[:16]."""
    assert signing.TRUSTED_INDEX_KEYS
    for kid, raw in signing.TRUSTED_INDEX_KEYS.items():
        assert len(raw) == 32 and key_id(raw) == kid
    assert "5a9779cc026d0460" in signing.TRUSTED_INDEX_KEYS


def test_test_vector_is_consistent_and_not_production():
    assert key_id(TEST_PUBLIC_KEY) == TEST_KEY_ID
    assert TEST_KEY_ID not in signing.TRUSTED_INDEX_KEYS
    assert sign_index(INDEX) and json.loads(sign_index(INDEX))["signatures"][0]["sig"] == VECTOR["signature_b64"]


def test_valid_signature_returns_key_id():
    assert verify_index_signature(INDEX, SIG, KEYS) == TEST_KEY_ID


def test_default_keys_resolved_at_call_time(monkeypatch):
    with pytest.raises(IndexSignatureError):
        verify_index_signature(INDEX, SIG)  # production keys do not know the test key
    monkeypatch.setattr(signing, "TRUSTED_INDEX_KEYS", KEYS)
    assert verify_index_signature(INDEX, SIG) == TEST_KEY_ID


def test_flipped_byte_in_index_rejected():
    bad = bytearray(INDEX)
    bad[10] ^= 1
    with pytest.raises(IndexSignatureError, match="does not verify"):
        verify_index_signature(bytes(bad), SIG, KEYS)


def test_flipped_byte_in_signature_rejected():
    raw = bytearray(base64.b64decode(VECTOR["signature_b64"]))
    raw[0] ^= 1
    doc = json.loads(SIG)
    doc["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(IndexSignatureError, match="does not verify"):
        verify_index_signature(INDEX, json.dumps(doc).encode(), KEYS)


def test_domain_separation():
    """A signature over the bare index bytes (no domain prefix) must not verify."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTOR["seed_hex"]))
    doc = json.loads(SIG)
    doc["signatures"][0]["sig"] = base64.b64encode(priv.sign(INDEX)).decode()
    with pytest.raises(IndexSignatureError):
        verify_index_signature(INDEX, json.dumps(doc).encode(), KEYS)


def test_unknown_key_rejected():
    with pytest.raises(IndexSignatureError):
        verify_index_signature(INDEX, SIG, {"0" * 16: TEST_PUBLIC_KEY})


def test_one_of_several_valid_is_enough():
    doc = json.loads(SIG)
    junk = {"alg": "ed25519", "key_id": "1" * 16, "sig": base64.b64encode(b"\x01" * 64).decode()}
    wrong = {"alg": "ed25519", "key_id": TEST_KEY_ID, "sig": base64.b64encode(b"\x02" * 64).decode()}
    doc["signatures"] = [junk, wrong, *doc["signatures"]]
    assert verify_index_signature(INDEX, json.dumps(doc).encode(), KEYS) == TEST_KEY_ID


@pytest.mark.parametrize("blob", [
    b"not json", b"[]", b"{}", b'{"format":"other/1","signatures":[]}',
    b'{"format":"plecost-index-sig/1","signatures":[]}',
    b'{"format":"plecost-index-sig/1","signatures":{}}',
    b'{"format":"plecost-index-sig/1","signatures":["x"]}',
    b'{"format":"plecost-index-sig/1","signatures":[{"alg":"rsa","key_id":"a","sig":"AA=="}]}',
    b'{"format":"plecost-index-sig/1","signatures":[{"alg":"ed25519","key_id":1,"sig":"AA=="}]}',
])
def test_malformed_signature_file_rejected(blob):
    with pytest.raises(IndexSignatureError):
        verify_index_signature(INDEX, blob, KEYS)


def test_wrong_length_and_bad_base64_rejected():
    for sig in (base64.b64encode(b"\x00" * 63).decode(), "!!!not-base64!!!", 5):
        doc = json.loads(SIG)
        doc["signatures"][0]["sig"] = sig
        with pytest.raises(IndexSignatureError):
            verify_index_signature(INDEX, json.dumps(doc).encode(), KEYS)


def test_oversize_and_too_many_signatures_rejected():
    with pytest.raises(IndexSignatureError, match="too large"):
        verify_index_signature(INDEX, b" " * 5000 + SIG, KEYS)
    doc = json.loads(SIG)
    doc["signatures"] = doc["signatures"] * 9
    with pytest.raises(IndexSignatureError, match="1 to 8"):
        verify_index_signature(INDEX, json.dumps(doc).encode(), KEYS)


# --- fetch_index wiring ---------------------------------------------------------------

async def test_fetch_index_missing_sig_raises_unless_allowed(monkeypatch, respx_mock):
    use_test_key(monkeypatch)
    mock_index_routes(respx_mock, INDEX)
    respx_mock.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(404))
    with pytest.raises(IndexSignatureError, match="index.json.sig missing"):
        await dl.fetch_index()
    assert (await dl.fetch_index(allow_unsigned=True))["schema"] == 2


async def test_fetch_index_allow_unsigned_warns_but_never_skips_invalid_sig(monkeypatch, respx_mock, caplog):
    use_test_key(monkeypatch)
    mock_index_routes(respx_mock, INDEX)
    respx_mock.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(404))
    with caplog.at_level("WARNING"):
        await dl.fetch_index(allow_unsigned=True)
    assert "UNSIGNED" in caplog.text
    mock_index_routes(respx_mock, INDEX, sig=sign_index(INDEX + b" "))  # signs other bytes
    with pytest.raises(IndexSignatureError):
        await dl.fetch_index(allow_unsigned=True)


async def test_fetch_index_refetches_once_after_a_bad_signature(monkeypatch, respx_mock):
    use_test_key(monkeypatch)
    mock_index_routes(respx_mock, INDEX)
    route = respx_mock.get(dl.INDEX_SIG_URL).mock(side_effect=[
        httpx.Response(200, content=sign_index(b"old")), httpx.Response(200, content=sign_index(INDEX))])
    assert (await dl.fetch_index())["schema"] == 2
    assert route.call_count == 2


async def test_fetch_index_gives_up_after_second_failure(monkeypatch, respx_mock):
    use_test_key(monkeypatch)
    mock_index_routes(respx_mock, INDEX)
    route = respx_mock.get(dl.INDEX_SIG_URL).mock(return_value=httpx.Response(200, content=sign_index(b"old")))
    with pytest.raises(IndexSignatureError):
        await dl.fetch_index()
    assert route.call_count == 2


@respx.mock
async def test_signature_verified_before_json_parse(monkeypatch):
    use_test_key(monkeypatch)
    body = b"not json at all"
    with respx.mock(assert_all_called=False) as router:
        mock_index_routes(router, body, sig=sign_index(b"other"))
        with pytest.raises(IndexSignatureError):  # not JSONDecodeError: the signature is checked first
            await dl.fetch_index()
