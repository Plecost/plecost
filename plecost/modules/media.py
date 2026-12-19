"""Media library enumeration through the REST API (PC-MED-001, INFO). REST only, no ?attachment_id= probing."""
from __future__ import annotations

import json

import httpx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.i18n import t
from plecost.models import Finding, Severity
from plecost.modules.base import ScanModule

_QUERY = "per_page=100&_fields=id,source_url,mime_type"
_ENDPOINTS = [f"/wp-json/wp/v2/media?{_QUERY}", f"/?rest_route=/wp/v2/media&{_QUERY}"]


def _urls(r: httpx.Response) -> list[str] | None:
    """source_url of every item when the body is a JSON list of media objects, else None."""
    if r.status_code != 200:
        return None
    try:
        data = json.loads(r.text)
    except ValueError:
        return None
    if not isinstance(data, list):
        return None
    return [str(i["source_url"]) for i in data if isinstance(i, dict) and i.get("source_url")]


class MediaModule(ScanModule):
    name = "media"
    depends_on = ["fingerprint"]

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return
        for path in _ENDPOINTS:
            try:
                r = await http.get(ctx.url + path, follow_redirects=False)
            except Exception as e:
                ctx.add_error(self.name, path, str(e), "network")
                continue
            urls = _urls(r)
            if urls is None:
                continue
            if urls:
                ctx.add_finding(Finding(
                    id="PC-MED-001", remediation_id="REM-MED-001",
                    title=t("findings.pc_med_001.title"), severity=Severity.INFO,
                    description=t("findings.pc_med_001.description"),
                    evidence={"method": "active", "url": ctx.url + path,
                              "total": r.headers.get("x-wp-total", str(len(urls))),
                              "urls": "\n".join(f"  - {u}" for u in urls[:100])},
                    remediation=t("findings.pc_med_001.remediation"), references=[],
                    cvss_score=None, module=self.name))
            return
