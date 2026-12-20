from __future__ import annotations

import base64
import json
import re
from dataclasses import InitVar, asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


_CATEGORY_EXACT: dict[str, str] = {
    # credentials / secrets
    "PC-MCFG-001": "credentials_exposed",
    "PC-MCFG-002": "credentials_exposed",
    "PC-MCFG-003": "credentials_exposed",
    # source code
    "PC-MCFG-004": "source_code_exposed",
    # debug
    "PC-MCFG-005": "debug_exposure",
    "PC-DBG-001":  "debug_exposure",
    # backups
    "PC-MCFG-006": "backup_files",
    # admin scripts
    "PC-MCFG-007": "admin_scripts",
    "PC-MCFG-008": "admin_scripts",
    # version disclosure
    "PC-MCFG-009": "version_disclosure",
    "PC-MCFG-010": "version_disclosure",
    "PC-MCFG-011": "version_disclosure",
    "PC-HDR-007":  "version_disclosure",
    "PC-HDR-008":  "version_disclosure",
    "PC-DBG-003":  "version_disclosure",
    "PC-WP-001":   "version_disclosure",
    "PC-WP-002":   "version_disclosure",
    # attack surface
    "PC-MCFG-012": "attack_surface",
    # Wave 1 additions
    "PC-MCFG-013": "debug_exposure",
    "PC-MCFG-014": "credentials_exposed",
    "PC-MCFG-015": "credentials_exposed",
    "PC-MCFG-016": "credentials_exposed",
    "PC-MCFG-017": "credentials_exposed",
    "PC-MCFG-018": "credentials_exposed",
    "PC-MCFG-019": "credentials_exposed",
    "PC-MCFG-020": "backup_files",
    "PC-DBG-002":  "debug_exposure",
    # http security headers
    "PC-HDR-001": "hsts",
    "PC-HDR-002": "clickjacking",
    "PC-HDR-003": "http_headers",
    "PC-HDR-004": "content_security_policy",
    "PC-HDR-005": "http_headers",
    "PC-HDR-006": "http_headers",
    # ssl/tls
    "PC-SSL-001": "ssl_redirect",
    "PC-SSL-002": "ssl_certificate",
    "PC-SSL-003": "hsts",
    # authentication
    "PC-AUTH-001": "authentication",
    "PC-AUTH-002": "open_registration",
    # woocommerce
    "PC-WC-004": "woocommerce_api_exposure",
    "PC-WC-005": "woocommerce_api_exposure",
    "PC-WC-006": "woocommerce_api_exposure",
    "PC-WC-007": "woocommerce_api_exposure",
    "PC-WC-013": "woocommerce_api_exposure",
    "PC-WC-020": "woocommerce_cve",
    "PC-WC-021": "woocommerce_cve",
    # wp-ecommerce cves
    "PC-WPEC-020": "wp_ecommerce_cve",
    "PC-WPEC-021": "wp_ecommerce_cve",
    # content / malicious code
    "PC-CNT-001": "card_skimmer",
    "PC-CNT-002": "suspicious_content",
    "PC-CNT-003": "suspicious_content",
    "PC-REST-004": "webshell",
}

_CATEGORY_PREFIXES: list[tuple[str, str]] = [
    ("PC-DIR-",    "directory_listing"),
    ("PC-USR-",    "user_enumeration"),
    ("PC-BRU-",    "brute_force"),
    ("PC-BRUTE-",  "brute_force"),
    ("PC-XMLRPC-", "xmlrpc"),
    ("PC-REST-",   "rest_api_exposure"),
    ("PC-WAF-",    "waf_detected"),
    ("PC-WC-",     "woocommerce_detection"),
    ("PC-WPEC-",   "wp_ecommerce"),
    ("PC-MGC-",    "card_skimmer"),
    ("PC-WSH-",    "webshell"),
    ("PC-MAL-",    "malware_artifact"),
    ("PC-SUP-",    "supply_chain"),
    ("PC-CVE-",    "cve"),
    ("PC-PRE-",    "infrastructure"),
    ("PC-TTH-",    "timthumb"),
    ("PC-EMRG-",   "emergency_scripts"),
    ("PC-WPH-",    "wp_hardening"),
    ("PC-BKP-",    "backup_files"),
    ("PC-MED-",    "media_enumeration"),
]


def derive_finding_category(finding_id: str) -> str:
    if finding_id in _CATEGORY_EXACT:
        return _CATEGORY_EXACT[finding_id]
    for prefix, category in _CATEGORY_PREFIXES:
        if finding_id.startswith(prefix):
            return category
    return "other"


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")  # slugs end up in probe URLs: refuse anything odd
_FORBIDDEN_HEADERS = {"content-length", "transfer-encoding", "connection"}


def validate_headers(headers: dict[str, str]) -> None:
    """Raise ValueError for non-token names, values with CR/LF/NUL, or framing headers."""
    for name, value in headers.items():
        if not _HEADER_NAME_RE.match(name):
            raise ValueError(f"Invalid header name: {name!r}")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise ValueError(f"Header not allowed: {name}")
        if any(c in value for c in "\r\n\0"):
            raise ValueError(f"Invalid characters in value of header {name}")


def strip_url_userinfo(url: str, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
    """Remove user:pass@ from a target URL so it never reaches results or reports.

    The credentials become a Basic Authorization header (an explicit Authorization header wins);
    the header is then sent only to the target (see PlecostHTTPClient._shape).
    """
    parts = urlsplit(url)
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if not at:
        return url, headers
    clean = urlunsplit(parts._replace(netloc=hostport))
    if userinfo and not any(k.lower() == "authorization" for k in headers):
        user, _, password = userinfo.partition(":")
        token = base64.b64encode(f"{unquote(user)}:{unquote(password)}".encode()).decode()
        headers = {**headers, "Authorization": f"Basic {token}"}
    return clean, headers


@dataclass
class Finding:
    """A scan finding.

    `cvss_score` is the original field and is kept as a deprecated alias of `cvss`;
    both are filled from whichever one is given and must agree if both are.
    """
    id: str                      # "PC-MCFG-001" — stable permanent ID
    remediation_id: str          # "REM-MCFG-001" — stable permanent ID
    title: str
    severity: Severity
    description: str
    evidence: dict[str, Any]
    remediation: str
    references: list[str]
    cvss_score: float | None
    module: str
    category: str = field(default="")
    # Typed CVE fields (additive; only populated for PC-CVE-* findings)
    cve_id: str | None = None
    has_exploit: bool = False
    kev: bool = False  # CISA Known Exploited Vulnerabilities
    fixed_version: str | None = None
    affected_range: str | None = None
    component: str | None = None  # plugin/theme slug, or "wordpress"
    component_type: str | None = None  # "plugin" | "theme" | "core"
    installed_version: str | None = None
    cvss: float | None = None
    cvss_vector: str | None = None  # not stored in the CVE DB
    epss: float | None = None  # EPSS probability 0..1, only for CVE findings
    exploit_refs: list[str] = field(default_factory=list)  # public exploit/PoC links (max 5)

    def __post_init__(self) -> None:
        if not self.category:
            self.category = derive_finding_category(self.id)
        # cvss_score is the deprecated alias of cvss: keep both populated and equal
        if self.cvss is None:
            self.cvss = self.cvss_score
        elif self.cvss_score is None:
            self.cvss_score = self.cvss
        elif self.cvss != self.cvss_score:
            raise ValueError(f"Finding {self.id}: cvss={self.cvss} conflicts with cvss_score={self.cvss_score}")


@dataclass
class PluginVuln:
    cve_id: str
    title: str
    severity: str          # "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    cvss_score: float | None
    has_exploit: bool
    version_range: str     # e.g. "1.0.0–2.3.4" or "*–*"
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)


@dataclass
class Plugin:
    slug: str
    version: str | None
    latest_version: str | None
    url: str
    outdated: bool = False
    abandoned: bool = False
    vulns: list[PluginVuln] = field(default_factory=list)
    # WordPress.org listing: "listed", "not_listed" (premium/custom/fake) or "closed"; None = not checked.
    wporg_status: str | None = None

    @property
    def vuln_count(self) -> int:
        return len(self.vulns)


@dataclass
class Theme:
    slug: str
    version: str | None
    latest_version: str | None
    url: str
    outdated: bool = False
    active: bool = True
    vulns: list[PluginVuln] = field(default_factory=list)


@dataclass
class User:
    id: int | None
    username: str
    display_name: str | None
    source: str  # "rest_api", "author_archive", "wp_sitemap", "rss_feed", "yoast_sitemap", "oembed", "html_author_link"


@dataclass
class ScanSummary:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


@dataclass
class WooCommerceInfo:
    detected: bool
    version: str | None
    active_plugins: list[str]   # e.g. ["core", "payments", "blocks", "stripe-gateway"]
    api_namespaces: list[str]   # e.g. ["wc/v3", "wc/store/v1"]


@dataclass
class WPECommerceInfo:
    detected: bool
    version: str | None
    active_gateways: list[str]   # e.g. ["chronopay"]
    checks_run: list[str]        # e.g. ["readme", "dir_listing", "cve_sqli"]


@dataclass
class MagecartInfo:
    detected: bool
    pages_scanned: list[str]
    scripts_analyzed: int
    malicious_domains: list[str]


@dataclass
class ScanError:
    """A non-fatal error recorded during a scan (see ScanContext.add_error)."""
    module: str
    target: str
    error: str
    kind: str = "exception"  # 'network' | 'timeout' | 'exception' | 'blocked'


@dataclass
class ModuleCoverage:
    """How far a module got. status: 'completed' | 'failed' | 'timed_out' | 'skipped'."""
    status: str = "completed"
    checked: int = 0
    failed: int = 0


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Not serializable: {type(obj)}")


@dataclass
class ScanResult:
    scan_id: str
    url: str
    timestamp: datetime
    duration_seconds: float
    is_wordpress: bool
    wordpress_version: str | None
    plugins: list[Plugin]
    themes: list[Theme]
    users: list[User]
    waf_detected: str | None
    findings: list[Finding]
    summary: ScanSummary
    blocked: bool = False
    woocommerce: WooCommerceInfo | None = None
    wp_ecommerce: WPECommerceInfo | None = None
    magecart: MagecartInfo | None = None
    cve_status: str = "ok"  # 'ok' | 'unavailable' | 'empty'
    cve_db_date: str | None = None  # last applied patch date, if known
    cve_error: str | None = None
    errors: list[ScanError] = field(default_factory=list)
    coverage: dict[str, ModuleCoverage] = field(default_factory=dict)
    timed_out: bool = False  # True when total_timeout cut the scan: result is partial
    waf_blocked_requests: int = 0  # 403 responses that looked like WAF block pages (coverage reduced)
    requests_by_module: dict[str, int] = field(default_factory=dict)  # requests sent, by module; sums to the total

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable dict (enums as values, datetimes as ISO strings)."""
        return dict(json.loads(json.dumps(asdict(self), default=_json_default)))

    def to_json(self, path: str) -> None:
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)


@dataclass
class ScanOptions:
    url: str
    concurrency: int = 10
    timeout: int = 10
    proxy: str | None = None
    modules: list[str] | None = None   # None = all modules
    skip_modules: list[str] = field(default_factory=list)
    credentials: tuple[str, str] | None = field(default=None, repr=False)
    stealth: bool = False
    aggressive: bool = False
    user_agent: str = "Plecost/4.0"
    random_user_agent: bool = False
    verify_ssl: bool = True
    force: bool = False
    deep: bool = False  # False = fast mode (top 150 plugins, top 50 themes); True = full wordlist
    output: str | None = None
    db_url: str | None = None  # None = default SQLite at ~/.plecost/db/plecost.db
    module_options: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)  # holds secrets (WooCommerce consumer_secret)
    # Brute force options (AC-16)
    brute_force: bool = False
    brute_force_wordlist: str | None = None
    brute_force_combine: bool = False
    brute_force_use_defaults: bool = False  # Use built-in ~70 password list

    # Result completeness (see ScanResult.errors / .coverage / .timed_out)
    require_cve_db: bool = False  # True: raise DatabaseNotFoundError if the CVE DB is unavailable or empty
    total_timeout: float | None = None  # seconds for the whole scan; on expiry a partial result is returned
    module_timeout: float | None = None  # seconds per module; on expiry the module is 'timed_out'
    # Consumed by modules (next wave); defaults keep the previous behaviour
    passive_only: bool = False  # only passive modules run; active ones are 'skipped'
    max_response_bytes: int | None = 2_000_000  # cap on response bodies read by modules
    plugin_wordlist_size: int | None = None  # None = 150 in fast mode, all in deep mode
    theme_wordlist_size: int | None = None  # None = 50 in fast mode, all in deep mode
    max_evidence_chars: int | None = 4000  # cap on evidence strings stored in findings
    allow_private_networks: bool = True  # False (SaaS): refuse private/loopback/link-local targets on every hop
    # Request shaping and CI options (4.10); "Host" only for the target host, "Cookie" goes to the jar
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    rate_limit: float | None = None  # max requests/second to the target, all modules; None = unlimited
    scope: list[str] = field(default_factory=list)  # extra in-scope hosts; empty = no restriction
    follow_redirects: bool = True  # default for requests that do not pass follow_redirects
    brute_force_resume: str | None = None  # JSON state file, updated while the attack runs
    brute_force_xmlrpc_multicall: bool = False  # only used when the WordPress version is known and < 4.4
    # The Authorization value built from --http-auth or URL userinfo (Basic). Only this exact value is
    # kept on anonymous probes; any other Authorization header (Bearer, app password) is dropped there.
    http_auth_header: str | None = field(default=None, repr=False)
    plugin_slugs: list[str] | None = None  # exact plugin slugs to probe, in order, instead of the DB wordlist
    theme_slugs: list[str] | None = None  # same for themes
    # Never valid: only present so a mistaken ScanOptions(user=..., password=...) gets a useful hint
    user: InitVar[str | None] = None
    password: InitVar[str | None] = None

    def __post_init__(self, user: str | None, password: str | None) -> None:
        if user is not None or password is not None:
            raise TypeError("ScanOptions has no 'user'/'password': use credentials=(user, password)")
        had_auth = any(k.lower() == "authorization" for k in self.headers)
        self.url, self.headers = strip_url_userinfo(self.url, self.headers)
        if not had_auth and self.http_auth_header is None:
            self.http_auth_header = self.headers.get("Authorization")  # added from URL userinfo
        validate_headers(self.headers)
        for slugs in (self.plugin_slugs, self.theme_slugs):
            bad = [s for s in slugs or [] if not SLUG_RE.match(s)]
            if bad:
                raise ValueError(f"invalid slug(s): {', '.join(map(repr, bad[:5]))}")
        for size in (self.plugin_wordlist_size, self.theme_wordlist_size):
            if size is not None and size < 0:
                raise ValueError("wordlist sizes must be >= 0")
