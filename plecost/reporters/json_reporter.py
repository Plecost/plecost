from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from plecost.models import ScanResult


def _build_findings_by_category(data: dict[str, Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = defaultdict(list)
    for finding in data.get("findings", []):
        grouped[finding.get("category", "other")].append(finding)
    return dict(sorted(grouped.items()))


def _document(result: ScanResult) -> dict[str, Any]:
    data = result.to_dict()
    data["findings_by_category"] = _build_findings_by_category(data)
    return data


def to_jsonl(results: Sequence[ScanResult]) -> str:
    """One compact JSONReporter object per line, one line per target."""
    return "".join(json.dumps(_document(r)) + "\n" for r in results)


def to_json_multi(results: Sequence[ScanResult]) -> str:
    """A single result stays an object (unchanged contract); several become an array."""
    docs = [_document(r) for r in results]
    return json.dumps(docs[0] if len(docs) == 1 else docs, indent=2)


class JSONReporter:
    def __init__(self, result: ScanResult) -> None:
        self._result = result

    def to_string(self) -> str:
        return json.dumps(_document(self._result), indent=2)

    def save(self, path: str) -> None:
        with open(path, "w") as f:
            f.write(self.to_string())
