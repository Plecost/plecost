"""SARIF 2.1.0 reporter. Stub: PC-A implements it."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from plecost.models import ScanResult


def to_sarif(results: Sequence[ScanResult], tool_version: str) -> dict[str, Any]:
    raise NotImplementedError
