"""CSV reporter. Stub: PC-A implements it."""
from __future__ import annotations

from collections.abc import Sequence

from plecost.models import ScanResult


def to_csv(results: Sequence[ScanResult]) -> str:
    raise NotImplementedError
