"""The OpenAPI schema is API: docs/openapi.json is the published copy and must match the app.

Regenerate on purpose with: PLECOST_UPDATE_OPENAPI=1 pytest tests/server/test_openapi_snapshot.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from plecost.server.app import create_app
from plecost.server.settings import ApiSettings

SNAPSHOT = Path(__file__).resolve().parents[2] / "docs" / "openapi.json"


def _schema() -> str:
    app = create_app(ApiSettings(redis_url="redis://127.0.0.1:1/0", api_token="t" * 32, signing_secret="s"))
    return json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"


def test_openapi_matches_the_published_snapshot() -> None:
    current = _schema()
    if os.environ.get("PLECOST_UPDATE_OPENAPI") == "1":
        SNAPSHOT.write_text(current, encoding="utf-8")
    assert SNAPSHOT.read_text(encoding="utf-8") == current, (
        "the OpenAPI schema changed; if intended, regenerate docs/openapi.json "
        "with PLECOST_UPDATE_OPENAPI=1"
    )


def test_snapshot_documents_every_endpoint() -> None:
    paths = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["paths"]
    for path in ("/v1/scans", "/v1/scans/{scan_id}", "/v1/scans/{scan_id}/sarif", "/v1/stats", "/healthz"):
        assert path in paths, path
