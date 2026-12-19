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

from plecost.database.patch_types import MagecartPatch, Patch, PatchIndex

logger = logging.getLogger(__name__)

GITHUB_REPO = "Plecost/plecost-db"
RELEASE_ASSET_NAME = "plecost.db"  # Deprecated: kept for backwards compatibility
PATCHES_RELEASE_TAG = "db-patches"
BASE_URL = f"https://github.com/{GITHUB_REPO}/releases/download/{PATCHES_RELEASE_TAG}"

INDEX_URL = f"{BASE_URL}/index.json"
INDEX_CHECKSUM_URL = f"{BASE_URL}/index.checksum"
FULL_JSON_URL = f"{BASE_URL}/full.json"
FULL_CHECKSUM_URL = f"{BASE_URL}/full.checksum"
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


async def fetch_index(token: str | None = None) -> PatchIndex:
    """Download and return the full index.json, verifying its SHA256 checksum."""
    # Fetch checksum with a separate client to avoid shared connection state
    async with _client(30, token, INDEX_CHECKSUM_URL) as ck_client:
        checksum_data = await _fetch_bytes(ck_client, INDEX_CHECKSUM_URL)
    expected_sha256 = checksum_data.decode().strip().split()[0]

    # Fetch index.json with its own client
    async with _client(30, token, INDEX_URL) as client:
        data = await _fetch_bytes(client, INDEX_URL, MAX_INDEX_BYTES)

    # Verify integrity
    actual = _sha256_bytes(data)
    if actual != expected_sha256:
        raise ValueError(
            f"SHA256 mismatch for index.json: expected {expected_sha256}, got {actual}"
        )

    result: PatchIndex = json.loads(data)
    return result


async def download_full_json(dest: Path, token: str | None = None) -> None:
    """Download the full.json patch file and verify its SHA256.

    Retries up to _MAX_RETRIES times on SHA256 mismatch to handle race conditions
    where a new GitHub release is published between the checksum fetch and the
    file download.
    """
    last_exc: Exception | None = None
    for attempt in range(_MAX_RETRIES):
        async with _client(300, token, FULL_JSON_URL) as client:
            # Fetch checksum and file in the same client session per attempt
            checksum_data = await _fetch_bytes(client, FULL_CHECKSUM_URL)
            expected_sha256 = checksum_data.decode().strip().split()[0]
            await _stream_to_file(client, FULL_JSON_URL, dest, MAX_FULL_BYTES)

        actual = _sha256_file(dest)
        if actual == expected_sha256:
            return  # success

        dest.unlink(missing_ok=True)
        last_exc = ValueError(
            f"SHA256 mismatch for full.json (attempt {attempt + 1}/{_MAX_RETRIES}): "
            f"expected {expected_sha256}, got {actual}"
        )

    raise last_exc or RuntimeError("no download attempts made")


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


_LEGACY_DB_MAX_SIZE = 100 * 1024 * 1024  # 100 MB


# Legacy function kept for backwards compatibility
async def download_latest_db(dest_path: str | Path, token: str | None = None) -> None:
    """
    DEPRECATED: downloads the legacy SQLite DB from GitHub releases.
    Use download_patches() instead.
    Kept for backwards compatibility with existing installations.
    """
    logger.warning("download_latest_db is deprecated; use update-db instead")

    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    api_url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"

    async with httpx.AsyncClient(timeout=60, follow_redirects=True) as client:
        r = await client.get(api_url, headers=headers)
        r.raise_for_status()
        release = r.json()

        asset_url = None
        asset_size: int | None = None
        for asset in release.get("assets", []):
            if asset["name"] == "plecost.db":
                asset_url = asset["browser_download_url"]
                asset_size = asset.get("size")
                break

        if not asset_url:
            raise RuntimeError(
                f"'plecost.db' not found in the latest release of {GITHUB_REPO}. "
                f"Run 'plecost build-db' to create the initial database."
            )

        # Enforce size limit before downloading
        if asset_size is not None and asset_size > _LEGACY_DB_MAX_SIZE:
            raise ValueError(
                f"Legacy DB asset exceeds size limit: {asset_size} bytes > "
                f"{_LEGACY_DB_MAX_SIZE} bytes (100 MB)"
            )

        received = 0
        async with client.stream("GET", asset_url, headers=headers) as resp:
            resp.raise_for_status()
            with open(dest, "wb") as f:
                async for chunk in resp.aiter_bytes(chunk_size=8192):
                    received += len(chunk)
                    if received > _LEGACY_DB_MAX_SIZE:
                        raise ValueError(
                            f"Legacy DB download exceeded size limit of "
                            f"{_LEGACY_DB_MAX_SIZE} bytes (100 MB)"
                        )
                    f.write(chunk)
