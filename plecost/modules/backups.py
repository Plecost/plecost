"""Backup and config-copy exposure (PC-BKP-001..003). Stub: PC-C implements run()."""
from __future__ import annotations

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.modules.base import ScanModule


class BackupsModule(ScanModule):
    name = "backups"
    depends_on = ["fingerprint"]

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        return None
