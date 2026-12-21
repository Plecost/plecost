from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from plecost.database.models import DbMetadata, MagecartDomain, NormalizedVuln, RejectedCve
from plecost.database.patch_types import MagecartPatch, Patch, PatchRecord

METADATA_KEY_LAST_PATCH = "last_patch_date"
UPSERT_BATCH_SIZE = 2_000

logger = logging.getLogger(__name__)


async def apply_magecart_patch(
    patch_data: MagecartPatch, sf: async_sessionmaker[AsyncSession]
) -> tuple[int, int]:
    """
    Apply a magecart-domains.json patch to the local database.
    Returns (upserted_count, deleted_count).
    Patch format: {"upserts": [...], "deletes": []}
    """
    upserts = patch_data.get("upserts", [])
    deletes = patch_data.get("deletes", [])

    async with sf() as session:
        # Prefetch every touched row in a few IN queries (one round trip per batch, not per row)
        domains = list({r["domain"] for r in upserts} | set(deletes))
        rows: dict[str, MagecartDomain] = {}
        for i in range(0, len(domains), UPSERT_BATCH_SIZE):
            result = await session.execute(
                select(MagecartDomain).where(MagecartDomain.domain.in_(domains[i:i + UPSERT_BATCH_SIZE]))
            )
            rows.update({m.domain: m for m in result.scalars()})

        upserted = 0
        for record in upserts:
            existing = rows.get(record["domain"])
            if existing:
                existing.category = record.get("category", existing.category)
                existing.source = record.get("source", existing.source)
                existing.added_date = record.get("added_date", existing.added_date)
                existing.is_active = record.get("is_active", existing.is_active)
            else:
                new = MagecartDomain(
                    domain=record["domain"],
                    category=record.get("category", "magecart"),
                    source=record.get("source", ""),
                    added_date=record.get("added_date", ""),
                    is_active=record.get("is_active", True),
                )
                session.add(new)
                rows[record["domain"]] = new
            upserted += 1

        # Soft-deletes: set is_active=False
        deleted = 0
        for domain in deletes:
            row = rows.get(domain)
            if row:
                row.is_active = False
                deleted += 1

        await session.commit()

    logger.info("Magecart patch applied: %d upserted, %d soft-deleted", upserted, deleted)
    return upserted, deleted


async def apply_patch(
    patch_data: Patch, sf: async_sessionmaker[AsyncSession], replace: bool = False,
) -> tuple[int, int]:
    """
    Apply a single JSON patch to the local database.
    replace=True (full baseline load): the vulnerability tables are emptied in the same transaction as the upserts.
    Returns (upserted_count, deleted_count).
    Two-phase: validate first, then single transaction.
    """
    upserts = patch_data.get("upsert", [])
    deletes = patch_data.get("delete", [])
    patch_date = patch_data.get("date", "")

    # Phase 1: validate (before touching DB)
    _validate_patch(upserts)

    logger.info(
        "Applying patch date=%s: %d upserts, %d deletes",
        patch_date,
        len(upserts),
        len(deletes),
    )

    # AC-2: upsert wins over delete when same cve_id appears in both arrays
    upserted_ids = {r["cve_id"] for r in upserts}

    # Phase 2: single transaction
    async with sf() as session:
        if replace:  # same transaction as the upserts: a failure leaves the old contents untouched
            await session.execute(delete(NormalizedVuln))
            await session.execute(delete(RejectedCve))
            await session.execute(delete(DbMetadata).where(DbMetadata.key == METADATA_KEY_LAST_PATCH))
        upserted = await _apply_upserts(session, upserts)
        deleted = await _apply_deletes(session, deletes, patch_date, upserted_ids)
        if patch_date:
            await _update_last_patch_date(session, patch_date)
        # AC-4: commit only if something was processed or the upserts list was empty
        # (a patch with only deletes or only a date update still needs to commit)
        if upserted > 0 or not upserts:
            await session.commit()

    logger.info("Patch applied: %d upserted, %d soft-deleted", upserted, deleted)
    return upserted, deleted


def _validate_patch(upserts: list[PatchRecord]) -> None:
    """Validate upsert records have required fields. Raises ValueError on failure."""
    required = {"cve_id", "software_type", "slug"}
    valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    for i, record in enumerate(upserts):
        missing = required - set(record.keys())
        if missing:
            raise ValueError(f"Patch record {i} missing fields: {missing}")
        # AC-5: reject empty slug
        if record.get("slug", None) == "":
            raise ValueError(f"Patch record {i} has empty slug")
        # AC-5: validate severity if present
        severity = record.get("severity")
        if severity is not None and severity not in valid_severities:
            raise ValueError(
                f"Patch record {i} has invalid severity {severity!r}; "
                f"must be one of {sorted(valid_severities)}"
            )


def _build_values(record: PatchRecord) -> dict[str, Any]:
    """Build a values dict from a patch record for use in upserts."""
    # AC-5: coerce None → False for has_exploit; None → [] for references
    has_exploit = record.get("has_exploit")
    if has_exploit is None:
        has_exploit = False
    references = record.get("references")
    if references is None:
        references = []
    raw_refs = record.get("exploit_refs") or []
    exploit_refs = [r for r in raw_refs if isinstance(r, str) and r.startswith(("http://", "https://"))][:5]
    return {
        "cve_id": record["cve_id"],
        "software_type": record["software_type"],
        "slug": record["slug"],
        "cpe_vendor": record.get("cpe_vendor", ""),
        "cpe_product": record.get("cpe_product", ""),
        "match_confidence": record.get("match_confidence", 1.0),
        "version_start_incl": record.get("version_start_incl"),
        "version_start_excl": record.get("version_start_excl"),
        "version_end_incl": record.get("version_end_incl"),
        "version_end_excl": record.get("version_end_excl"),
        "cvss_score": record.get("cvss_score"),
        "severity": record.get("severity", "MEDIUM"),
        "title": record.get("title", ""),
        "description": record.get("description", ""),
        "remediation": record.get("remediation", ""),
        "references_json": json.dumps(references),
        "has_exploit": has_exploit,
        "kev": bool(record.get("kev")),
        "exploit_refs_json": json.dumps(exploit_refs),
        "published_at": record.get("published_at", ""),
    }


async def _apply_upserts(session: AsyncSession, upserts: list[PatchRecord]) -> int:
    """Upsert CVE records. Remote is source of truth (overwrites local)."""
    # AC-4: deduplicate by (cve_id, slug) — last record in the batch wins
    deduped: dict[tuple[str, str], PatchRecord] = {}
    for record in upserts:
        deduped[(record["cve_id"], record["slug"])] = record
    deduped_records = list(deduped.values())

    count = 0
    for start in range(0, len(deduped_records), UPSERT_BATCH_SIZE):
        batch = deduped_records[start:start + UPSERT_BATCH_SIZE]
        cve_ids = list({r["cve_id"] for r in batch})
        # AC-1: remove from rejected_cves before reinserting into normalized_vulns
        await session.execute(delete(RejectedCve).where(RejectedCve.cve_id.in_(cve_ids)))
        # One SELECT for the whole batch; (cve_id, slug) matched in Python — portable SQLite/PG
        result = await session.execute(select(NormalizedVuln).where(NormalizedVuln.cve_id.in_(cve_ids)))
        existing_rows = {(v.cve_id, v.slug): v for v in result.scalars()}
        for record in batch:
            values = _build_values(record)
            existing = existing_rows.get((record["cve_id"], record["slug"]))
            if existing:
                for k, v in values.items():
                    setattr(existing, k, v)
            else:
                session.add(NormalizedVuln(**values))
            count += 1
        if len(batch) < UPSERT_BATCH_SIZE:
            break  # partial last batch: the caller's commit flushes it, no savepoint needed
        logger.debug("Flushed batch at %d records", count)
        # A failed flush must abort the whole patch: swallowing it would lose CVEs
        # while last_patch_date advances, so the next run would never retry them.
        async with session.begin_nested():
            try:
                await session.flush()
            except Exception:
                logger.error("Batch flush failed at %d records — aborting patch", count)
                raise
    return count


async def _apply_deletes(
    session: AsyncSession,
    cve_ids: list[str],
    patch_date: str,
    upserted_ids: set[str] | None = None,
) -> int:
    """Move deleted CVEs to rejected_cves table instead of physical delete."""
    now = patch_date or datetime.now(UTC).strftime("%Y-%m-%d")
    skip = upserted_ids or set()
    # AC-2: skip cve_ids that were also upserted in this patch (upsert wins); dedupe, keep order
    ids = [c for c in dict.fromkeys(cve_ids) if c not in skip]
    count = 0
    for start in range(0, len(ids), UPSERT_BATCH_SIZE):
        chunk = ids[start:start + UPSERT_BATCH_SIZE]
        # AC-6: only ids currently in normalized_vulns go to rejected_cves
        in_vulns = set((await session.execute(
            select(NormalizedVuln.cve_id).where(NormalizedVuln.cve_id.in_(chunk)).distinct()
        )).scalars())
        if not in_vulns:
            continue
        already = set((await session.execute(
            select(RejectedCve.cve_id).where(RejectedCve.cve_id.in_(in_vulns))
        )).scalars())
        for cve_id in chunk:
            if cve_id in in_vulns and cve_id not in already:
                session.add(RejectedCve(cve_id=cve_id, reason="deleted", rejected_at=now))
        await session.execute(delete(NormalizedVuln).where(NormalizedVuln.cve_id.in_(in_vulns)))
        count += len(in_vulns)
    return count


async def _update_last_patch_date(session: AsyncSession, date: str) -> None:
    # AC-3: validate ISO 8601 format (YYYY-MM-DD) before comparing/storing
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        logger.warning("_update_last_patch_date: invalid date %r — skipping update", date)
        return
    row = await session.get(DbMetadata, METADATA_KEY_LAST_PATCH)
    if row:
        # Only update if new date is more recent
        row.value = max(row.value, date)
    else:
        session.add(DbMetadata(key=METADATA_KEY_LAST_PATCH, value=date))


async def get_last_patch_date(sf: async_sessionmaker[AsyncSession]) -> str | None:
    """Returns the date of the last applied patch, or None if no patches applied yet."""
    async with sf() as session:
        row = await session.get(DbMetadata, METADATA_KEY_LAST_PATCH)
        return str(row.value) if row else None
