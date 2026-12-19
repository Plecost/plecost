from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
import re
from pathlib import Path
from urllib.parse import urlparse

import httpx
from tenacity import AsyncRetrying, RetryCallState, retry_if_exception_type, stop_after_attempt

from plecost.database.patch_types import MagecartPatch, Patch, PatchIndex
from plecost.database.signing import verify_index_signature
from plecost.exceptions import IndexSignatureError

logger = logging.getLogger(__name__)

GITHUB_REPO = "Plecost/plecost-db"
PATCHES_RELEASE_TAG = "db-patches"
BASE_URL = f"https://github.com/{GITHUB_REPO}/releases/download/{PATCHES_RELEASE_TAG}"

INDEX_URL = f"{BASE_URL}/index.json"
INDEX_CHECKSUM_URL = f"{BASE_URL}/index.checksum"
INDEX_SIG_URL = f"{BASE_URL}/index.json.sig"
FULL_JSON_URL = f"{BASE_URL}/full.json"
MAGECART_DOMAINS_URL = f"{BASE_URL}/magecart-domains.json"
MAGECART_DOMAINS_CHECKSUM_URL = f"{BASE_URL}/magecart-domains.checksum"

_RETRY_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 3

_GITHUB_HOSTNAMES = frozenset({"raw.githubusercontent.com", "github.com"})
_GITHUB_DOMAIN_SUFFIX = ".github.com"
# Release downloads redirect github.com -> release-assets.githubusercontent.com (older: objects.*)
_GITHUB_CONTENT_SUFFIX = ".githubusercontent.com"

MAX_INDEX_BYTES = 5 * 1024 * 1024
MAX_PATCH_BYTES = 50 * 1024 * 1024
MAX_FULL_BYTES = 150 * 1024 * 1024  # real full.json is ~31 MB; ~5x headroom
_MAX_SMALL_BYTES = 1024 * 1024  # checksums and other tiny files
MAX_SIG_BYTES = 4096
REFETCH_DELAY = 3.0  # seconds before re-fetching index + sig after a failed check (upload race)


class ChecksumMismatchError(ValueError):
    """A downloaded file does not match the SHA256 announced for it."""


def refetch_retrying() -> AsyncRetrying:
    """One retry after a short delay: the producer replaces index.json and its .sig non-atomically."""
    def _wait(_: RetryCallState) -> float:
        return REFETCH_DELAY

    return AsyncRetrying(
        stop=stop_after_attempt(2), wait=_wait,
        retry=retry_if_exception_type((ChecksumMismatchError, IndexSignatureError)), reraise=True,
    )

WP_VERSION_CHECK_URL = "https://api.wordpress.org/core/version-check/1.7/"  # fixed, https only, no redirects
_WP_VERSION_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){1,3}$")


def _is_allowed_url(url: str) -> bool:
    """https only, and only GitHub hosts: applies to every request and every redirect hop."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return parsed.scheme == "https" and (
        host in _GITHUB_HOSTNAMES
        or host.endswith(_GITHUB_DOMAIN_SUFFIX)
        or host.endswith(_GITHUB_CONTENT_SUFFIX)
    )


async def _guard_request(request: httpx.Request) -> None:
    if not _is_allowed_url(str(request.url)):
        raise ValueError(f"Refusing to fetch non-GitHub or non-https URL: {request.url.host}")


def _client(timeout: float, token: str | None, url: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout, follow_redirects=True, headers=_make_headers(token, url),
        event_hooks={"request": [_guard_request]},
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_declared_size(resp: httpx.Response, max_bytes: int) -> None:
    declared = resp.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise ValueError(f"Download too large: {declared} bytes > limit {max_bytes}")


async def _fetch_bytes(client: httpx.AsyncClient, url: str, max_bytes: int = _MAX_SMALL_BYTES) -> bytes:
    last_exc: httpx.HTTPStatusError | None = None
    for attempt in range(_MAX_RETRIES + 1):
        try:
            async with client.stream("GET", url) as r:
                r.raise_for_status()
                _check_declared_size(r, max_bytes)
                buf = bytearray()
                async for chunk in r.aiter_bytes(chunk_size=65536):
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise ValueError(f"Download exceeded size limit of {max_bytes} bytes")
                return bytes(buf)
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            if exc.response.status_code not in _RETRY_STATUS_CODES or attempt >= _MAX_RETRIES:
                raise
            delay = 2 ** attempt + random.uniform(0, 1)
            await asyncio.sleep(delay)
    raise last_exc or RuntimeError(f"no attempts made for {url}")


async def _stream_to_file(client: httpx.AsyncClient, url: str, dest: Path, max_bytes: int) -> None:
    async with client.stream("GET", url) as resp:
        resp.raise_for_status()
        _check_declared_size(resp, max_bytes)
        received = 0
        try:
            with open(dest, "wb") as f:
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    received += len(chunk)
                    if received > max_bytes:
                        raise ValueError(f"Download exceeded size limit of {max_bytes} bytes")
                    f.write(chunk)
        except ValueError:
            dest.unlink(missing_ok=True)
            raise


async def fetch_wp_latest_version() -> str:
    """Latest stable WordPress core version from api.wordpress.org (size-capped, validated)."""
    async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
        data = await _fetch_bytes(client, WP_VERSION_CHECK_URL)
    offers = json.loads(data)["offers"]
    version = str(offers[0]["version"])
    if not _WP_VERSION_RE.match(version):
        raise ValueError(f"Unexpected WordPress version string: {version[:32]!r}")
    return version


async def fetch_remote_index_checksum(token: str | None = None) -> str:
    """Fetch only the checksum of the remote index (cheap, ~64 bytes)."""
    async with _client(30, token, INDEX_CHECKSUM_URL) as client:
        data = await _fetch_bytes(client, INDEX_CHECKSUM_URL)
    return data.decode().strip()


async def _fetch_index_once(token: str | None, allow_unsigned: bool) -> PatchIndex:
    async with _client(30, token, INDEX_CHECKSUM_URL) as ck_client:
        checksum_data = await _fetch_bytes(ck_client, INDEX_CHECKSUM_URL)
    expected_sha256 = checksum_data.decode().strip().split()[0]

    async with _client(30, token, INDEX_URL) as client:
        data = await _fetch_bytes(client, INDEX_URL, MAX_INDEX_BYTES)
        actual = _sha256_bytes(data)
        if actual != expected_sha256:
            raise ChecksumMismatchError(
                f"SHA256 mismatch for index.json: expected {expected_sha256}, got {actual}"
            )
        try:
            sig = await _fetch_bytes(client, INDEX_SIG_URL, MAX_SIG_BYTES)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            if not allow_unsigned:
                raise IndexSignatureError("index.json.sig missing") from exc
            logger.warning("index.json.sig is missing: continuing UNSIGNED (allow-unsigned is set)")
            sig = b""

    if sig:  # an invalid signature always raises, whatever allow_unsigned says
        verify_index_signature(data, sig)
    index: PatchIndex = json.loads(data)
    if not isinstance(index, dict):
        raise ValueError("index.json is not a JSON object")
    return index


async def fetch_index(token: str | None = None, allow_unsigned: bool = False) -> PatchIndex:
    """Download index.json, check its SHA256 and its ed25519 signature before parsing it.

    On a checksum or signature failure the index and its signature are re-fetched once after a
    short delay (the producer replaces both files non-atomically) before raising.
    """
    async for attempt in refetch_retrying():
        with attempt:
            return await _fetch_index_once(token, allow_unsigned)
    raise AssertionError("unreachable")  # pragma: no cover


async def download_full_json(dest: Path, expected_sha256: str, token: str | None = None) -> None:
    """Download full.json and check it once against the SHA256 announced by the signed index."""
    async with _client(300, token, FULL_JSON_URL) as client:
        await _stream_to_file(client, FULL_JSON_URL, dest, MAX_FULL_BYTES)
    actual = _sha256_file(dest)
    if actual != expected_sha256:
        dest.unlink(missing_ok=True)
        raise ChecksumMismatchError(
            f"SHA256 mismatch for full.json: expected {expected_sha256}, got {actual}"
        )


async def download_patch(url: str, expected_sha256: str, token: str | None = None) -> Patch:
    """Download a single daily patch JSON and verify its SHA256. Returns parsed JSON."""
    if not _is_allowed_url(url):  # index-provided URLs are untrusted
        raise ValueError(f"Refusing patch URL outside https GitHub hosts: {urlparse(url).hostname}")
    async with _client(60, token, url) as client:
        data = await _fetch_bytes(client, url, MAX_PATCH_BYTES)

    actual = _sha256_bytes(data)
    if actual != expected_sha256:
        raise ValueError(
            f"SHA256 mismatch for {url}: expected {expected_sha256}, got {actual}"
        )

    result: Patch = json.loads(data)
    return result


def _is_github_url(url: str) -> bool:
    """Return True only if the URL hostname is a trusted GitHub host."""
    hostname = urlparse(url).hostname or ""
    return hostname.endswith(_GITHUB_DOMAIN_SUFFIX) or hostname in _GITHUB_HOSTNAMES


def _make_headers(token: str | None, url: str = "") -> dict[str, str]:
    """Build request headers.

    The Authorization header is only added when:
    - A token is provided, AND
    - The URL hostname ends in .github.com or is raw.githubusercontent.com.

    If no URL is provided (legacy callers), the header is always included when
    a token is present (backwards compatibility).
    """
    headers: dict[str, str] = {"Accept": "application/json"}
    if token and (not url or _is_github_url(url)):
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def download_magecart_domains(token: str | None = None) -> MagecartPatch:
    """Download magecart-domains.json and verify its SHA256. Returns parsed JSON."""
    async with _client(60, token, MAGECART_DOMAINS_URL) as client:
        # Fetch checksum first
        checksum_data = await _fetch_bytes(client, MAGECART_DOMAINS_CHECKSUM_URL)
        expected_sha256 = checksum_data.decode().strip().split()[0]

        # Fetch JSON
        data = await _fetch_bytes(client, MAGECART_DOMAINS_URL, MAX_PATCH_BYTES)

    actual = _sha256_bytes(data)
    if actual != expected_sha256:
        raise ValueError(
            f"SHA256 mismatch for magecart-domains.json: expected {expected_sha256}, got {actual}"
        )

    result: MagecartPatch = json.loads(data)
    return result
