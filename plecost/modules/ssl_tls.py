from __future__ import annotations

import httpx

from plecost.engine.context import ScanContext
from plecost.engine.http_client import PlecostHTTPClient
from plecost.models import Finding, Severity
from plecost.modules.base import ScanModule


class SSLTLSModule(ScanModule):
    name = "ssl_tls"
    depends_on = ["fingerprint"]

    async def run(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        if not ctx.is_wordpress and not ctx.opts.force:
            return
        await self._check_http_redirect(ctx, http)
        await self._check_ssl_cert(ctx, http)

    async def _check_http_redirect(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        """Check that HTTP redirects to HTTPS."""
        if not ctx.url.startswith("https://"):
            return
        http_url = ctx.url.replace("https://", "http://", 1)
        try:
            # Shared client (proxy, caps, SSRF guard); no redirect following to see the raw status
            r = await http.get(http_url + "/", follow_redirects=False)
            if r.status_code not in (301, 302, 308):
                ctx.add_finding(Finding(
                    id="PC-SSL-001", remediation_id="REM-SSL-001",
                    title="HTTP to HTTPS redirect is missing",
                    severity=Severity.HIGH,
                    description="The site does not redirect HTTP traffic to HTTPS.",
                    evidence={"url": http_url, "status_code": r.status_code},
                    remediation="Configure web server to redirect all HTTP traffic to HTTPS.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"],
                    cvss_score=None, module=self.name
                ))
        except Exception:
            pass

    async def _check_ssl_cert(self, ctx: ScanContext, http: PlecostHTTPClient) -> None:
        """Check for SSL certificate issues."""
        if not ctx.url.startswith("https://") or not ctx.opts.verify_ssl:
            return  # with verify_ssl=False the shared client cannot see certificate errors
        try:
            await http.get(ctx.url + "/")
        except (httpx.ConnectError, httpx.TransportError) as e:
            if "ssl" in str(e).lower() or "certificate" in str(e).lower() or "tls" in str(e).lower():
                ctx.add_finding(Finding(
                    id="PC-SSL-002", remediation_id="REM-SSL-002",
                    title="SSL certificate is invalid or expired",
                    severity=Severity.HIGH,
                    description=f"SSL certificate validation failed: {e}",
                    evidence={"url": ctx.url, "error": str(e)},
                    remediation="Renew or replace the SSL certificate. Use Let's Encrypt for free certificates.",
                    references=["https://letsencrypt.org/"],
                    cvss_score=None, module=self.name
                ))
        except Exception:
            pass

