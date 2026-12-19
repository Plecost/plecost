"""Ed25519 verification of the CVE index published by plecost-db (index.json.sig)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from plecost.exceptions import IndexSignatureError

__all__ = ["IndexSignatureError", "SIGNATURE_DOMAIN", "TRUSTED_INDEX_KEYS", "key_id", "verify_index_signature"]

# key_id -> raw 32-byte ed25519 public key. Rotation: ship old + new, later drop the old one.
TRUSTED_INDEX_KEYS: Final[Mapping[str, bytes]] = {
    "5a9779cc026d0460": base64.b64decode("OGsa+NbV4HiWNbmbk8Jj8CxYyBTp6SjkPWfqW5odcNQ="),
}
SIGNATURE_DOMAIN: Final = b"plecost-index-v1\n"
SIG_FORMAT: Final = "plecost-index-sig/1"
MAX_SIG_FILE_BYTES: Final = 4096
MAX_SIGNATURES: Final = 8


def key_id(raw: bytes) -> str:
    """Key identifier: first 16 hex chars of sha256 of the raw public key."""
    return hashlib.sha256(raw).hexdigest()[:16]


def _decode_signature(value: object) -> bytes:
    if not isinstance(value, str):
        raise IndexSignatureError("index.json.sig: signature is not a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IndexSignatureError("index.json.sig: signature is not valid base64") from exc
    if len(raw) != 64:
        raise IndexSignatureError("index.json.sig: signature must be exactly 64 bytes")
    return raw


def verify_index_signature(index: bytes, sig: bytes, keys: Mapping[str, bytes] | None = None) -> str:
    """Verify `index` against the signature file `sig`; return the key_id that verified.

    Any one valid signature from a trusted key is enough; entries from unknown keys are
    skipped. `keys` defaults to TRUSTED_INDEX_KEYS, resolved at call time.
    """
    trusted = TRUSTED_INDEX_KEYS if keys is None else keys
    if len(sig) > MAX_SIG_FILE_BYTES:
        raise IndexSignatureError("index.json.sig is too large")
    try:
        doc = json.loads(sig)
    except ValueError as exc:
        raise IndexSignatureError("index.json.sig is not valid JSON") from exc
    entries = doc.get("signatures") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or doc.get("format") != SIG_FORMAT or not isinstance(entries, list):
        raise IndexSignatureError("index.json.sig has an unexpected format")
    if not 1 <= len(entries) <= MAX_SIGNATURES:
        raise IndexSignatureError(f"index.json.sig must hold 1 to {MAX_SIGNATURES} signatures")

    message = SIGNATURE_DOMAIN + index
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("alg") != "ed25519" or not isinstance(entry.get("key_id"), str):
            raise IndexSignatureError("index.json.sig has a malformed signature entry")
        signature = _decode_signature(entry.get("sig"))
        raw_key = trusted.get(entry["key_id"])
        if raw_key is None:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, message)
        except InvalidSignature:
            continue
        return str(entry["key_id"])
    raise IndexSignatureError("index.json signature does not verify against any trusted key")
