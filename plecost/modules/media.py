"""Media library enumeration through the REST API (PC-MED-001). Stub: PC-C implements run()."""
from __future__ import annotations

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.modules.base import ScanModule


class MediaModule(ScanModule):
    name = "media"
    depends_on = ["fingerprint"]

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        return None
