from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from packaging.version import InvalidVersion, Version
from sqlalchemy import desc, inspect, select
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.orm import defer
from sqlalchemy import Connection, Select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from plecost.database.models import (
    DbMetadata,
    EpssScore,
    MagecartDomain,
    NormalizedVuln,
    PluginsWordlist,
    RejectedCve,
    ThemesWordlist,
)

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityRecord:
    cve_id: str
    software_type: str
    software_slug: str
    version_start_incl: str | None
    version_start_excl: str | None
    version_end_incl: str | None
    version_end_excl: str | None
    cvss_score: float | None
    severity: str
    title: str
    description: str
    remediation: str
    references: list[str]
    has_exploit: bool
    published_at: str
    match_confidence: float
    kev: bool = False
    exploit_refs: list[str] = field(default_factory=list)


class CVEStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession], engine: AsyncEngine | None = None) -> None:
        self._sf = session_factory
        self._engine = engine
        # "table.column" entries absent from an old schema; scans never migrate (only update_db does)
        self.missing_columns: set[str] = set()

    async def check_schema(self) -> set[str]:
        """Read-only: record which expected newer columns the DB lacks, so queries can degrade."""
        if self._engine is None:
            return set()
        expected = {
            "normalized_vulns": ["kev", "exploit_refs_json"],
            "plugins_wordlist": ["latest_version"],
            "themes_wordlist": ["latest_version", "active_installs"],
        }

        def _inspect(conn: Connection) -> set[str]:
            insp = inspect(conn)
            out: set[str] = set()
            for table, cols in expected.items():
                if insp.has_table(table):
                    have = {c["name"] for c in insp.get_columns(table)}
                    out |= {f"{table}.{c}" for c in cols if c not in have}
            if not insp.has_table("epss_scores"):
                out.add("epss_scores.epss")
            return out

        async with self._engine.connect() as conn:
            self.missing_columns = await conn.run_sync(_inspect)
        return self.missing_columns

    def _vuln_select(self) -> Select[tuple[NormalizedVuln]]:
        stmt = select(NormalizedVuln)
        if "normalized_vulns.kev" in self.missing_columns:
            stmt = stmt.options(defer(NormalizedVuln.kev))
        if "normalized_vulns.exploit_refs_json" in self.missing_columns:
            stmt = stmt.options(defer(NormalizedVuln.exploit_refs_json))
        return stmt

    @classmethod
    def from_url(cls, db_url: str) -> CVEStore:
        import os

        from plecost.database.engine import make_engine, make_session_factory
        if db_url.startswith("sqlite"):
            # Extract path from sqlite+aiosqlite:///path or sqlite:///path
            path = db_url.split("///", 1)[-1]
            # AC-7: skip existence check for in-memory databases
            if path and path != ":memory:" and not os.path.exists(path):
                raise FileNotFoundError(
                    f"CVE database not found at {path}. Run 'plecost update-db' to download it."
                )
        engine = make_engine(db_url)
        return cls(make_session_factory(engine), engine=engine)

    async def dispose(self) -> None:
        """Dispose the underlying engine, releasing all connections and background threads."""
        if self._engine is not None:
            await self._engine.dispose()

    async def get_db_date(self) -> str | None:
        """Date of the last applied patch (db_metadata), or None."""
        from plecost.database.patch_applier import get_last_patch_date
        return await get_last_patch_date(self._sf)

    async def get_wp_latest_version(self) -> str | None:
        """Latest WordPress core version stored by update-db, or None."""
        async with self._sf() as session:
            row = await session.get(DbMetadata, "wp_latest_version")
            return str(row.value) if row else None

    async def get_epss(self, cve_ids: list[str]) -> dict[str, float]:
        """cve_id -> EPSS probability for the ids that have a score; {} when the table is missing."""
        if "epss_scores.epss" in self.missing_columns or not cve_ids:
            return {}
        out: dict[str, float] = {}
        try:
            async with self._sf() as session:
                for i in range(0, len(cve_ids), 500):  # bound IN-list size (SQLite/PG parameter limits)
                    result = await session.execute(
                        select(EpssScore.cve_id, EpssScore.epss).where(EpssScore.cve_id.in_(cve_ids[i:i + 500])))
                    out.update({c: float(s) for c, s in result.all()})
        except (OperationalError, ProgrammingError):  # table absent on a DB never updated by 4.10
            return {}
        return out

    async def get_rejected_ids(self) -> set[str]:
        """Return all cve_ids present in rejected_cves."""
        async with self._sf() as session:
            result = await session.execute(select(RejectedCve.cve_id))
            return set(result.scalars().all())

    async def find(
        self,
        software_type: str,
        slug: str,
        installed_version: str,
        rejected_ids: set[str] | None = None,
    ) -> list[VulnerabilityRecord]:
        # AC-10: if rejected_ids not supplied, fetch them (backwards-compatible)
        if rejected_ids is None:
            rejected_ids = await self.get_rejected_ids()

        async with self._sf() as session:
            result = await session.execute(
                self._vuln_select().where(
                    NormalizedVuln.software_type == software_type,
                    NormalizedVuln.slug == slug,
                )
            )
            rows = result.scalars().all()

        try:
            iv = Version(installed_version)
        except (InvalidVersion, ValueError):
            return []

        return [
            self._to_record(row) for row in rows
            if self._is_affected(iv, row) and row.cve_id not in rejected_ids
        ]

    def _is_affected(self, iv: Version, row: NormalizedVuln) -> bool:
        try:
            start_i = Version(row.version_start_incl) if row.version_start_incl else None
            start_e = Version(row.version_start_excl) if row.version_start_excl else None
            end_i = Version(row.version_end_incl) if row.version_end_incl else None
            end_e = Version(row.version_end_excl) if row.version_end_excl else None

            if start_i and iv < start_i:
                return False
            if start_e and iv <= start_e:
                return False
            if end_i and iv > end_i:
                return False
            if end_e and iv >= end_e:
                return False
            # If no ranges are defined we cannot determine which versions are
            # affected — do NOT report to avoid flooding with historical CVEs
            # (e.g. WordPress 1.x CVEs from 2004 matching WP 7.0).
            if all(r is None for r in [start_i, start_e, end_i, end_e]):
                logger.debug(
                    "CVE %s for %s/%s has no version range — skipped (may miss this CVE)",
                    row.cve_id,
                    row.software_type,
                    row.slug,
                )
                return False
            return True
        except (InvalidVersion, ValueError):
            return False

    def _to_record(self, row: NormalizedVuln) -> VulnerabilityRecord:
        return VulnerabilityRecord(
            cve_id=row.cve_id,
            software_type=row.software_type,
            software_slug=row.slug,
            version_start_incl=row.version_start_incl,
            version_start_excl=row.version_start_excl,
            version_end_incl=row.version_end_incl,
            version_end_excl=row.version_end_excl,
            cvss_score=row.cvss_score,
            severity=row.severity,
            title=row.title,
            description=row.description,
            remediation=row.remediation,
            references=json.loads(row.references_json or "[]"),
            has_exploit=row.has_exploit,
            kev=False if "normalized_vulns.kev" in self.missing_columns else bool(row.kev),
            published_at=row.published_at,
            match_confidence=row.match_confidence,
            exploit_refs=[] if "normalized_vulns.exploit_refs_json" in self.missing_columns
            else json.loads(row.exploit_refs_json or "[]"),
        )

    async def find_all_by_slug(
        self,
        software_type: str,
        slug: str,
        rejected_ids: set[str] | None = None,
    ) -> list[VulnerabilityRecord]:
        """Return all known CVEs for a slug, regardless of installed version."""
        # AC-10: if rejected_ids not supplied, fetch them (backwards-compatible)
        if rejected_ids is None:
            rejected_ids = await self.get_rejected_ids()

        async with self._sf() as session:
            conditions = [
                NormalizedVuln.software_type == software_type,
                NormalizedVuln.slug == slug,
            ]
            if rejected_ids:
                conditions.append(NormalizedVuln.cve_id.not_in(rejected_ids))

            result = await session.execute(self._vuln_select().where(*conditions))
            rows = result.scalars().all()

        return [self._to_record(row) for row in rows]

    async def get_plugins_wordlist(self, top_n: int | None = None) -> list[str]:
        """Return plugin slugs ordered by popularity. If top_n is set, return only the top N."""
        async with self._sf() as session:
            q = select(PluginsWordlist.slug).order_by(desc(PluginsWordlist.active_installs))
            if top_n is not None:
                q = q.limit(top_n)
            result = await session.execute(q)
            return list(result.scalars().all())

    async def get_themes_wordlist(self, top_n: int | None = None) -> list[str]:
        """Return theme slugs ordered by popularity. If top_n is set, return only the top N."""
        async with self._sf() as session:
            q = select(ThemesWordlist.slug)
            if "themes_wordlist.active_installs" not in self.missing_columns:
                q = q.order_by(desc(ThemesWordlist.active_installs))
            if top_n is not None:
                q = q.limit(top_n)
            result = await session.execute(q)
            return list(result.scalars().all())

    async def get_magecart_domains(self, domains: list[str]) -> list[MagecartDomain]:
        """Return MagecartDomain rows matching the given domains (active only)."""
        if not domains:
            return []
        async with self._sf() as session:
            result = await session.execute(
                select(MagecartDomain).where(
                    MagecartDomain.domain.in_(domains),
                    MagecartDomain.is_active.is_(True),
                )
            )
            return list(result.scalars().all())

    async def get_wordlist_meta(self, kind: str, slugs: list[str]) -> dict[str, tuple[str, str]]:
        """slug -> (latest_version, last_updated) for 'plugins' or 'themes' slugs present in the wordlist."""
        model = PluginsWordlist if kind == "plugins" else ThemesWordlist
        if f"{model.__tablename__}.latest_version" in self.missing_columns:
            return {}  # old schema: latest version unknown
        out: dict[str, tuple[str, str]] = {}
        async with self._sf() as session:
            for i in range(0, len(slugs), 500):  # bound IN-list size (SQLite/PG parameter limits)
                result = await session.execute(
                    select(model.slug, model.latest_version, model.last_updated).where(
                        model.slug.in_(slugs[i:i + 500]))
                )
                out.update({slug: (latest or "", updated or "") for slug, latest, updated in result.all()})
        return out
