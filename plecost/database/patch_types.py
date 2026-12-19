"""Shapes of the JSON documents published by plecost-db (index.json and patch files)."""
from __future__ import annotations

from typing import TypedDict


class PatchRecord(TypedDict, total=False):
    """One CVE upsert record. cve_id, software_type and slug are required (checked at runtime)."""

    cve_id: str
    software_type: str
    slug: str
    cpe_vendor: str
    cpe_product: str
    match_confidence: float
    version_start_incl: str | None
    version_start_excl: str | None
    version_end_incl: str | None
    version_end_excl: str | None
    cvss_score: float | None
    severity: str
    title: str
    description: str
    remediation: str
    references: list[str] | None
    has_exploit: bool | None
    kev: bool | None
    exploit_refs: list[str] | None
    published_at: str


class Patch(TypedDict, total=False):
    date: str
    upsert: list[PatchRecord]
    delete: list[str]


class MagecartRecord(TypedDict, total=False):
    domain: str
    category: str
    source: str
    added_date: str
    is_active: bool


class MagecartPatch(TypedDict, total=False):
    upserts: list[MagecartRecord]
    deletes: list[str]


class PatchInfo(TypedDict, total=False):
    date: str
    url: str
    sha256: str


class FullInfo(TypedDict, total=False):
    url: str
    sha256: str
    date: str
    records: int


class PatchIndex(TypedDict, total=False):
    schema: int
    generated_at: str
    full: FullInfo
    patches: list[PatchInfo]
