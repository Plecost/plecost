"""Library entry points to update and inspect the CVE database (SQLite or PostgreSQL)."""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from sqlalchemy import CursorResult, Result, delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from plecost.database.downloader import (
    download_full_json,
    download_patch,
    fetch_index,
    fetch_remote_index_checksum,
    fetch_wp_latest_version,
    refetch_retrying,
)
from plecost.database.engine import make_engine, make_session_factory
from plecost.database.local_patches import apply_local_corrections
from plecost.database.models import (
    Base,
    DbMetadata,
    EpssScore,
    NormalizedVuln,
    PluginsWordlist,
    ThemesWordlist,
)
from plecost.database.patch_applier import apply_patch, get_last_patch_date
from plecost.database.patch_types import Patch, PatchIndex
from plecost.exceptions import DatabaseLockedError, DatabaseUpdateError
from plecost.models import SLUG_RE

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import (
        AsyncConnection,
        AsyncEngine,
        AsyncSession,
        async_sessionmaker,
    )

logger = logging.getLogger(__name__)

LOCK_KEY = "update_lock"
BASELINE_KEY = "full_baseline"  # index schema of the full.json this DB was built from; missing = legacy pipeline
LOCK_TTL = timedelta(minutes=30)
DEFAULT_SQLITE_PATH = Path.home() / ".plecost" / "db" / "plecost.db"


@dataclass
class UpdateResult:
    db_url_kind: str
    updated: bool
    full_loaded: bool
    patches_applied: int
    upserted: int
    deleted: int
    last_patch_date: str | None
    index_checksum: str | None
    plecost_version: str


@dataclass
class DbStatus:
    available: bool
    last_patch_date: str | None
    index_checksum: str | None
    vuln_count: int
    error: str | None
    wp_latest_version: str | None = None


def _plecost_version() -> str:
    try:
        return version("plecost")
    except PackageNotFoundError:
        return "unknown"


def _resolve_db_url(db_url: str | None) -> tuple[str, str]:
    """Return (url, kind) applying env/default; kind is 'sqlite' or 'postgresql'."""
    url = db_url or os.environ.get("PLECOST_DB_URL") or f"sqlite+aiosqlite:///{DEFAULT_SQLITE_PATH}"
    if url.startswith("sqlite+aiosqlite://"):
        return url, "sqlite"
    if url.startswith("postgresql"):
        return url, "postgresql"
    raise DatabaseUpdateError(
        "Unsupported database URL: use 'sqlite+aiosqlite:///...' or 'postgresql+asyncpg://...'"
    )


def _sqlite_path(url: str) -> Path:
    return Path(url.replace("sqlite+aiosqlite:///", "", 1))


def _ts(moment: datetime) -> str:
    # Fixed-width format so string comparison equals chronological comparison
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


async def _acquire_lease(sf: async_sessionmaker[AsyncSession]) -> str:
    """Take the update lease atomically; return its expiry token. Short transactions only."""
    now = datetime.now(UTC)
    expiry = _ts(now + LOCK_TTL)
    try:
        async with sf() as session:
            session.add(DbMetadata(key=LOCK_KEY, value=expiry))
            try:
                await session.commit()
                return expiry
            except IntegrityError:
                await session.rollback()
        async with sf() as session:
            res = await session.execute(
                update(DbMetadata)
                .where(DbMetadata.key == LOCK_KEY, DbMetadata.value < _ts(now))
                .values(value=expiry)
            )
            await session.commit()
            if _rowcount(res) != 1:
                raise DatabaseLockedError("Another update is in progress (update lease is held).")
    except OperationalError as exc:
        if "locked" in str(exc).lower():  # SQLite: another writer holds the file
            raise DatabaseLockedError("Database is locked by another writer; try again shortly.") from exc
        raise
    return expiry


async def _refresh_lease(sf: async_sessionmaker[AsyncSession], expiry: str) -> str:
    """Extend our own lease; raises DatabaseLockedError if it was lost (expired and taken over)."""
    new_expiry = _ts(datetime.now(UTC) + LOCK_TTL)
    async with sf() as session:
        res = await session.execute(
            update(DbMetadata)
            .where(DbMetadata.key == LOCK_KEY, DbMetadata.value == expiry)
            .values(value=new_expiry)
        )
        await session.commit()
        if _rowcount(res) != 1:
            raise DatabaseLockedError("The update lease was lost (expired and taken by another updater).")
    return new_expiry


def _rowcount(res: Result[tuple[object, ...]]) -> int:
    """Rows matched by an UPDATE/DELETE (AsyncSession.execute is typed as the generic Result)."""
    return res.rowcount if isinstance(res, CursorResult) else -1


async def _release_lease(sf: async_sessionmaker[AsyncSession], expiry: str) -> None:
    # Match our own expiry so we never delete a lease re-acquired by someone else after expiry
    async with sf() as session:
        await session.execute(
            delete(DbMetadata).where(DbMetadata.key == LOCK_KEY, DbMetadata.value == expiry)
        )
        await session.commit()


_LATEST_VERSION_COLUMNS = [
    ("plugins_wordlist", "latest_version", "VARCHAR(50) DEFAULT ''"),
    ("themes_wordlist", "latest_version", "VARCHAR(50) DEFAULT ''"),
]
_KEV_COLUMN = ("normalized_vulns", "kev", "BOOLEAN DEFAULT FALSE")
_EXPLOIT_REFS_COLUMN = ("normalized_vulns", "exploit_refs_json", "TEXT DEFAULT '[]'")
_EXPLOIT_REFS_KEY = "normalized_vulns.exploit_refs_json"


async def _apply_pg_migrations(conn: AsyncConnection) -> list[str]:
    """Add columns missing on existing PostgreSQL tables (create_all never alters).

    Checks information_schema first so the ACCESS EXCLUSIVE lock of ALTER TABLE is only
    taken when a column is really missing, and never waits more than 5 s for it.
    """
    from sqlalchemy import text

    wanted = [*_LATEST_VERSION_COLUMNS, _KEV_COLUMN, _EXPLOIT_REFS_COLUMN]
    rows = await conn.execute(text(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name IN ('plugins_wordlist','themes_wordlist','normalized_vulns')"
    ))
    have = {(r[0], r[1]) for r in rows.fetchall()}
    missing = [(t, c, d) for t, c, d in wanted if (t, c) not in have]
    if not missing:
        return []
    await conn.execute(text("SET LOCAL lock_timeout = '5s'"))
    for table, column, definition in missing:
        await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {definition}"))
    return [f"{t}.{c}" for t, c, _ in missing]


async def _apply_sqlite_migrations(conn: AsyncConnection) -> list[str]:
    """Add columns introduced after the initial schema release (SQLite ALTER TABLE); returns "table.column" added."""
    from sqlalchemy import text

    migrations: list[tuple[str, str, str]] = [
        # (table, column, column_definition)
        ("themes_wordlist", "active_installs", "INTEGER DEFAULT 0"),
        *_LATEST_VERSION_COLUMNS,
        _KEV_COLUMN,
        _EXPLOIT_REFS_COLUMN,
    ]
    added: list[str] = []
    for table, column, definition in migrations:
        result = await conn.execute(text(f"PRAGMA table_info({table})"))
        existing_columns = {row[1] for row in result.fetchall()}
        if existing_columns and column not in existing_columns:  # empty = table absent
            await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {definition}"))
            added.append(f"{table}.{column}")
    return added


async def _get_metadata(sf: async_sessionmaker[AsyncSession], key: str) -> str | None:
    async with sf() as session:
        row = await session.get(DbMetadata, key)
        return str(row.value) if row else None


async def _set_metadata(sf: async_sessionmaker[AsyncSession], key: str, value: str) -> None:
    async with sf() as session:
        row = await session.get(DbMetadata, key)
        if row:
            row.value = value
        else:
            session.add(DbMetadata(key=key, value=value))
        await session.commit()


_SLUG_RE = SLUG_RE  # slugs end up in probe URLs: refuse anything odd
_WPORG_QUERY = (
    "?action={action}&request[browse]=popular"  # without browse=popular the themes API returns brand-new empty themes
    "&request[fields][active_installs]=1&request[fields][version]=1&request[fields][last_updated]=1"
    "&request[per_page]={per_page}&request[page]={page}"
)
_WPORG_PLUGINS_URL = "https://api.wordpress.org/plugins/info/1.2/" + _WPORG_QUERY.replace("{action}", "query_plugins")
_WPORG_THEMES_URL = "https://api.wordpress.org/themes/info/1.1/" + _WPORG_QUERY.replace("{action}", "query_themes")


async def _fetch_wordlist(
    session_factory: async_sessionmaker[AsyncSession],
    api_url_template: str,
    items_key: str,
    model: type[PluginsWordlist | ThemesWordlist],
    max_pages: int,
) -> int:
    """Page through the popular list of wordpress.org and upsert slug/active_installs/version. Returns rows stored."""
    per_page = 100
    collected: dict[str, dict[str, str | int]] = {}
    for page in range(1, max_pages + 1):
        try:
            data = json.loads(await _download_capped(api_url_template.format(page=page, per_page=per_page), _JSON_MAX_BYTES))
            items = data.get(items_key) if isinstance(data, dict) else None
        except Exception as exc:
            logger.warning("wordpress.org %s page %d failed (%s); keeping the %d slugs fetched so far", items_key, page, exc, len(collected))
            break
        if not isinstance(items, list) or not items:
            break
        for item in items:
            slug = item.get("slug") if isinstance(item, dict) else None
            if not isinstance(slug, str) or not _SLUG_RE.match(slug):
                continue
            installs = item.get("active_installs")
            collected[slug] = {
                "slug": slug, "active_installs": installs if isinstance(installs, int) and installs >= 0 else 0,
                "latest_version": str(item.get("version") or "")[:50], "last_updated": str(item.get("last_updated") or "")[:30],
            }
        if len(items) < per_page:
            break
    if not collected:
        return 0

    async with session_factory() as session:
        existing = set((await session.execute(select(model.slug))).scalars())
        rows = list(collected.values())
        new = [r for r in rows if r["slug"] not in existing]
        old = [r for r in rows if r["slug"] in existing]
        if new:  # executemany by primary key: portable across SQLite and PostgreSQL (no ON CONFLICT dialects)
            await session.execute(insert(model), new)
        if old:
            await session.execute(update(model), old)
        await session.commit()
    return len(collected)


async def _sync_active_installs(sf: async_sessionmaker[AsyncSession]) -> None:
    """
    Fill and refresh PluginsWordlist / ThemesWordlist from the wordpress.org popular lists.

    The published CVE patches carry no wordlist, so this is the only source of the slugs a fast or
    deep scan walks. Upsert: new slugs are inserted, known ones get fresh active_installs and
    version. Never raises: if the API is down the scan keeps whatever the DB already has.
    """
    # 50 x 100 plugins = the documented 4750+; 10 x 100 themes = the documented 900+ (deep walks every slug)
    for url, key, model, pages in (
        (_WPORG_PLUGINS_URL, "plugins", PluginsWordlist, 50), (_WPORG_THEMES_URL, "themes", ThemesWordlist, 10),
    ):
        try:
            stored = await _fetch_wordlist(sf, url, key, model, pages)
            logger.info("wordpress.org popular %s: %d stored", key, stored)
        except Exception as exc:
            logger.warning("could not sync %s wordlist from WP.org: %s", key, exc)


async def _wordlists_empty(sf: async_sessionmaker[AsyncSession]) -> bool:
    async with sf() as session:
        for model in (PluginsWordlist, ThemesWordlist):
            if (await session.execute(select(model.slug).limit(1))).first() is not None:
                return False
    return True


async def _clean_low_confidence_records(sf: async_sessionmaker[AsyncSession]) -> int:
    """
    Remove normalized_vulns records where match_confidence=0.5 and slug is not
    in any known wordlist. These are fallback records from the old pipeline that
    map CVEs to non-existent WordPress slugs, causing false positives.
    No-op while both wordlists are empty (every slug would look unknown).
    Returns the number of records deleted.
    """
    if await _wordlists_empty(sf):
        return 0
    async with sf() as session:
        # Subquery: slugs present in either wordlist
        known_slugs_q = (
            select(PluginsWordlist.slug)
            .union(select(ThemesWordlist.slug))
        )
        res = await session.execute(
            delete(NormalizedVuln).where(
                NormalizedVuln.match_confidence == 0.5,
                NormalizedVuln.slug.notin_(known_slugs_q),
            )
        )
        deleted = max(_rowcount(res), 0)
        await session.commit()
        return deleted


async def _sync_wp_latest_version(sf: async_sessionmaker[AsyncSession]) -> None:
    """Store the latest WordPress core version (db_metadata wp_latest_version); never raises."""
    try:
        await _set_metadata(sf, "wp_latest_version", await fetch_wp_latest_version())
    except Exception as exc:
        logger.warning("WordPress latest version sync failed: %s", exc)


KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # same schema; cisa.gov answers 403 to some datacenter IPs
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)


async def _download_kev() -> bytes:
    """The KEV catalog from cisa.gov, or from the GitHub mirror when that fails; raises the cisa.gov error if both fail."""
    first: Exception | None = None
    for url in KEV_URLS:
        try:
            return await _download_capped(url, _JSON_MAX_BYTES, {"User-Agent": f"plecost/{_plecost_version()}"})
        except Exception as exc:
            first = first or exc
            logger.info("CISA KEV: %s failed (%s)", url, exc)
    raise first or RuntimeError("no KEV URL")


async def _sync_cisa_kev(sf: async_sessionmaker[AsyncSession]) -> None:
    """Update has_exploit=True for CVEs listed in the CISA Known Exploited Vulnerabilities catalog.

    AC-3 / G-004: Called after _sync_active_installs at the end of update_db.
    If the CISA API is unavailable, a warning is printed and the function returns
    without crashing.
    """
    try:
        data = json.loads(await _download_kev())
        kev_ids: set[str] = {v["cveID"] for v in data.get("vulnerabilities", []) if v.get("cveID")}
        if not kev_ids:
            logger.info("CISA KEV: empty catalog, nothing to mark.")
            return
        async with sf() as session:
            result = await session.execute(
                update(NormalizedVuln)
                .where(NormalizedVuln.cve_id.in_(kev_ids))
                .values(has_exploit=True, kev=True)
            )
            await session.commit()
            count = _rowcount(result)
        if count > 0:
            logger.info(f"CISA KEV: {count} CVE(s) marked as KEV")
        else:
            logger.info("CISA KEV: no matching CVEs in local DB")
    except Exception as exc:
        logger.warning(f"CISA KEV sync failed: {exc}")


EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_EPSS_MAX_BYTES = 10 * 1024 * 1024
_JSON_MAX_BYTES = 10 * 1024 * 1024  # KEV catalog and one wordpress.org page are ~1 MB
_EPSS_MAX_LINES = 1_000_000
_EPSS_MAX_LINE_BYTES = 512


async def _download_capped(url: str, max_bytes: int, headers: dict[str, str] | None = None) -> bytes:
    """GET url (following redirects) and abort as soon as the body exceeds max_bytes."""
    buf = bytearray()
    # identity: aiter_raw() skips httpx's decoding, so a gzip-compressed wordpress.org page would arrive undecodable
    async with (
        httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"Accept-Encoding": "identity", **(headers or {})}) as client,
        client.stream("GET", url) as resp,
    ):
        resp.raise_for_status()
        async for chunk in resp.aiter_raw():
            buf += chunk
            if len(buf) > max_bytes:
                raise ValueError(f"download exceeds {max_bytes} bytes")
    return bytes(buf)


def _parse_epss(raw: bytes, wanted: set[str]) -> tuple[dict[str, float], str, str]:
    """Stream-parse the gzipped EPSS CSV: (scores for wanted ids, score_date, model_version).

    Lines are read one at a time with a size cap each and a cap on the line count, so a
    decompression bomb cannot exhaust memory (never gzip.decompress).
    """
    scores: dict[str, float] = {}
    score_date = model_version = ""
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as fh:
        for _ in range(_EPSS_MAX_LINES):
            line = fh.readline(_EPSS_MAX_LINE_BYTES)
            if not line:
                break
            text_line = line.decode("utf-8", "replace").strip()
            if text_line.startswith("#"):
                for part in text_line.lstrip("#").split(","):
                    key, _, val = part.partition(":")
                    if key == "model_version":
                        model_version = val
                    elif key == "score_date":
                        score_date = val
                continue
            row = next(csv.reader([text_line]), [])
            if len(row) < 2 or row[0] not in wanted:
                continue
            try:
                scores[row[0]] = float(row[1])
            except ValueError:
                continue
    return scores, score_date, model_version


async def _sync_epss(sf: async_sessionmaker[AsyncSession]) -> None:
    """Replace epss_scores with the EPSS scores of the CVEs in normalized_vulns; never raises."""
    try:
        raw = await _download_capped(EPSS_URL, _EPSS_MAX_BYTES)
        async with sf() as session:
            wanted = set((await session.execute(select(NormalizedVuln.cve_id).distinct())).scalars().all())
        scores, score_date, model_version = _parse_epss(raw, wanted)
        if not scores:
            logger.info("EPSS: no matching scores, keeping the current table.")
            return
        async with sf() as session:  # one transaction: readers see the old or the new table, never half
            await session.execute(delete(EpssScore))
            items = list(scores.items())
            for i in range(0, len(items), 1000):
                session.add_all(EpssScore(cve_id=c, epss=s) for c, s in items[i:i + 1000])
            await session.commit()
        await _set_metadata(sf, "epss_score_date", score_date)
        await _set_metadata(sf, "epss_model_version", model_version)
        logger.info("EPSS: %d score(s) stored (score date %s)", len(scores), score_date)
    except Exception as exc:
        logger.warning("EPSS sync failed: %s", exc)


class _Lease:
    """The held update lease; refresh() extends it so long updates never lose it mid-way."""

    def __init__(self, sf: async_sessionmaker[AsyncSession], expiry: str) -> None:
        self._sf, self.expiry = sf, expiry

    async def refresh(self) -> None:
        self.expiry = await _refresh_lease(self._sf, self.expiry)


async def _create_schema(engine: AsyncEngine) -> None:
    """create_all; two updaters on an empty DB can race on CREATE TABLE, so retry once."""
    for attempt in (0, 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            return
        except (ProgrammingError, IntegrityError, OperationalError):
            if attempt:
                raise
            logger.info("Schema creation raced with another updater; retrying once.")


async def _safe_release(sf: async_sessionmaker[AsyncSession], expiry: str) -> None:
    """Release the lease without ever masking the exception that is propagating."""
    try:
        await _release_lease(sf, expiry)
    except Exception as exc:
        logger.warning("Could not release the update lease (it will expire on its own): %s", exc)


async def update_db(
    db_url: str | None = None,
    github_token: str | None = None,
    force_full: bool = False,
    allow_unsigned: bool = False,
) -> UpdateResult:
    """Download and apply CVE database patches from GitHub releases.

    db_url defaults to env PLECOST_DB_URL, then ~/.plecost/db/plecost.db;
    github_token defaults to env GITHUB_TOKEN. Raises DatabaseUpdateError
    (DatabaseLockedError when another update holds the lease). The index must carry a valid
    ed25519 signature; allow_unsigned=True only tolerates a MISSING signature (never an invalid one).
    """
    url, kind = _resolve_db_url(db_url)
    token = github_token or os.environ.get("GITHUB_TOKEN")
    if kind == "sqlite":
        _sqlite_path(url).parent.mkdir(parents=True, exist_ok=True)

    engine = make_engine(url)
    result = UpdateResult(kind, False, False, 0, 0, 0, None, None, _plecost_version())
    try:
        try:
            await _create_schema(engine)
        except Exception as exc:
            raise DatabaseUpdateError(f"Cannot initialise the database schema: {exc}") from exc
        sf = make_session_factory(engine)

        lease = _Lease(sf, await _acquire_lease(sf))
        try:
            try:
                async with engine.begin() as conn:  # DDL only under the lease
                    if kind == "sqlite":
                        added = await _apply_sqlite_migrations(conn)
                    else:
                        added = await _apply_pg_migrations(conn)
                # rows loaded before the column existed lack exploit_refs: reload everything once
                force_full = force_full or _EXPLOIT_REFS_KEY in added
            except Exception as exc:
                raise DatabaseUpdateError(f"Cannot migrate the database schema: {exc}") from exc
            await _run_update(sf, token, force_full, result, lease, allow_unsigned)
        except DatabaseUpdateError:
            raise
        except Exception as exc:
            raise DatabaseUpdateError(f"Database update failed: {exc}") from exc
        finally:
            await _safe_release(sf, lease.expiry)
    finally:
        await engine.dispose()
    return result


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_INDEX_MAX_AGE = timedelta(days=7)


def _parse_generated_at(value: object) -> datetime:
    """Parse an ISO timestamp (legacy '+00:00' or 'Z'); naive values are taken as UTC."""
    if not isinstance(value, str):
        raise DatabaseUpdateError("remote index has no valid generated_at")
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        raise DatabaseUpdateError(f"remote index has an invalid generated_at: {value[:40]!r}") from exc
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _check_index_freshness(index: PatchIndex, stored: str | None, allow_unsigned: bool) -> None:
    """Rollback guard: refuse an index older than the one already applied; warn if it is stale."""
    raw = index.get("generated_at")
    if raw is None and allow_unsigned:
        return
    generated = _parse_generated_at(raw)
    if stored is not None and generated < _parse_generated_at(stored):
        raise DatabaseUpdateError("remote index is older than the one already applied")
    _warn_if_stale(raw)


def _warn_if_stale(raw: object) -> None:
    """Warn when the signed generated_at is older than 7 days (index.checksum is unsigned, so this also runs when up to date)."""
    if raw is None:
        return
    try:
        generated = _parse_generated_at(raw)
    except DatabaseUpdateError:
        return
    if datetime.now(UTC) - generated > _INDEX_MAX_AGE:
        logger.warning("The remote CVE index was generated more than 7 days ago (%s); it may be stale.", raw)


def _full_sha256(index: PatchIndex) -> str:
    full = index.get("full")
    sha = full.get("sha256") if isinstance(full, dict) else None
    if not isinstance(sha, str) or not _SHA256_RE.match(sha):
        raise DatabaseUpdateError("remote index has no valid full.sha256")
    return sha


async def _run_update(
    sf: async_sessionmaker[AsyncSession], token: str | None, force_full: bool, result: UpdateResult,
    lease: _Lease, allow_unsigned: bool = False,
) -> None:
    try:
        remote_checksum = await fetch_remote_index_checksum(token)
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        if code == 404:
            msg = "CVE patch database not found on GitHub (the 'db-patches' release may not exist)."
        elif code == 401:
            msg = "GitHub authentication failed (401). Check the GitHub token."
        else:
            msg = f"GitHub returned {code}."
        raise DatabaseUpdateError(msg) from e
    except httpx.HTTPError as e:
        raise DatabaseUpdateError(f"Cannot reach GitHub releases: {e}") from e

    result.index_checksum = remote_checksum
    result.last_patch_date = await get_last_patch_date(sf)
    await _sync_wp_latest_version(sf)  # cheap; refreshed even when the CVE data is current
    stored_baseline = await _get_metadata(sf, BASELINE_KEY)
    if await _get_metadata(sf, "index_checksum") == remote_checksum and not force_full and stored_baseline is not None:
        logger.info("CVE database is already up to date.")
        if await _wordlists_empty(sf):  # a DB built before the wordlist sync existed: fill it without a full reload
            await _sync_active_installs(sf)
        _warn_if_stale(await _get_metadata(sf, "index_generated_at"))
        return

    index = await fetch_index(token, allow_unsigned)
    stored_generated_at = await _get_metadata(sf, "index_generated_at")
    _check_index_freshness(index, stored_generated_at, allow_unsigned)

    # full.json is rebuilt daily (its sha changes every day), so the baseline marker is the stable index schema
    baseline = str(index.get("schema"))
    rebuild = stored_baseline != baseline
    if result.last_patch_date is None or force_full or rebuild:
        logger.info("Downloading full CVE database (~50 MB)%s...", " to rebuild a legacy/outdated DB" if rebuild else "")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            async for attempt in refetch_retrying():  # upload race: re-fetch the index once
                with attempt:
                    if attempt.retry_state.attempt_number > 1:
                        index = await fetch_index(token, allow_unsigned)
                        _check_index_freshness(index, stored_generated_at, allow_unsigned)
                    await download_full_json(tmp_path, _full_sha256(index), token)
            await lease.refresh()
            with open(tmp_path, encoding="utf-8") as fh:  # text + dict only, no extra bytes copy
                patch_data: Patch = json.load(fh)
            upserted, deleted = await apply_patch(patch_data, sf, replace=True)
            del patch_data
            await _set_metadata(sf, BASELINE_KEY, baseline)
            await lease.refresh()
        finally:
            tmp_path.unlink(missing_ok=True)
        result.full_loaded = True
        result.upserted += upserted
        result.deleted += deleted
        logger.info("Full database loaded: %d CVEs upserted, %d removed.", upserted, deleted)

    raw_patches = index.get("patches")
    patch_list = raw_patches if isinstance(raw_patches, list) else []
    last_patch_date = await get_last_patch_date(sf) or "0000-00-00"
    missing = [p for p in patch_list if isinstance(p, dict) and str(p.get("date", "")) > last_patch_date]
    for info in sorted(missing, key=lambda x: str(x.get("date", ""))):
        await lease.refresh()
        patch_data = await download_patch(str(info["url"]), str(info["sha256"]), token)
        upserted, deleted = await apply_patch(patch_data, sf)
        result.patches_applied += 1
        result.upserted += upserted
        result.deleted += deleted
        logger.info("Patch %s: %d upserted, %d removed", info["date"], upserted, deleted)

    # The wordlists come first: the cleanup below keeps only slugs that are in them
    logger.info("Syncing plugin/theme popularity from WP.org...")
    await _sync_active_installs(sf)

    # Only after every download verified and applied: never delete data on a failed fetch
    cleaned = await _clean_low_confidence_records(sf)
    if cleaned > 0:
        logger.info("Cleaned %d low-confidence records from previous pipeline.", cleaned)

    upserted_c, deleted_c = await apply_local_corrections(sf)
    if upserted_c or deleted_c:
        logger.info("Local corrections applied: %d upserted, %d corrected.", upserted_c, deleted_c)

    await _set_metadata(sf, "index_checksum", remote_checksum)
    generated_at = index.get("generated_at")
    if isinstance(generated_at, str):
        await _set_metadata(sf, "index_generated_at", generated_at)
    logger.info("Syncing CISA Known Exploited Vulnerabilities...")
    await _sync_cisa_kev(sf)
    logger.info("Syncing EPSS scores...")
    await _sync_epss(sf)

    result.updated = True
    result.last_patch_date = await get_last_patch_date(sf)


async def db_status(db_url: str | None = None) -> DbStatus:
    """Report the state of the local CVE database. Never raises for a missing/empty DB."""
    try:
        url, kind = _resolve_db_url(db_url)
        if kind == "sqlite" and not _sqlite_path(url).is_file():
            return DbStatus(False, None, None, 0, "Database file not found")
        engine = make_engine(url)
        try:
            sf = make_session_factory(engine)
            async with sf() as session:
                count = (await session.execute(select(func.count()).select_from(NormalizedVuln))).scalar_one()
            last = await get_last_patch_date(sf)
            checksum = await _get_metadata(sf, "index_checksum")
            wp_latest = await _get_metadata(sf, "wp_latest_version")
        finally:
            await engine.dispose()
    except Exception as exc:
        return DbStatus(False, None, None, 0, str(exc))
    return DbStatus(count > 0 or last is not None, last, checksum, int(count), None, wp_latest)
