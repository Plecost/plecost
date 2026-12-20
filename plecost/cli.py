from __future__ import annotations

import asyncio
import base64
import sys
from enum import Enum
from pathlib import Path
from typing import IO, Any

import typer
from rich.console import Console

from plecost.catalog import _FINDINGS_REGISTRY, _finding_key
from plecost.database.update import (  # noqa: F401  (re-exported for tests)
    _apply_sqlite_migrations,
    _clean_low_confidence_records,
    _sync_active_installs,
    _sync_cisa_kev,
)
from plecost.i18n import set_language, t
from plecost.models import SLUG_RE, ScanOptions, ScanResult, validate_headers

app = typer.Typer(name="plecost", help="Black-box WordPress security scanner.")


def _print_version(value: bool) -> None:
    if value:
        from importlib.metadata import version

        typer.echo(f"plecost {version('plecost')}")
        raise typer.Exit()


@app.callback()
def _main(
    version_flag: bool = typer.Option(
        False, "--version", callback=_print_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    """Black-box WordPress security scanner."""
console = Console()


# ---------------------------------------------------------------------------
# File lock helpers (AC-1 / G-024)
# ---------------------------------------------------------------------------

def _acquire_db_lock(lock_path: Path) -> IO[Any]:
    """Acquire an exclusive file lock to prevent concurrent update-db runs.

    Raises RuntimeError immediately if another process holds the lock.
    Windows: file locking is skipped (not supported via fcntl); a warning is
    printed and execution continues without a lock.
    """
    lock_file: IO[Any] = open(lock_path, "w")
    if sys.platform == "win32":
        # msvcrt.locking requires exact byte counts and is cumbersome for a
        # simple advisory lock; skip silently on Windows.
        console.print("[yellow]Warning: file locking not supported on Windows; running without lock.[/yellow]")
        return lock_file
    import fcntl
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock_file.close()
        raise RuntimeError(
            f"Another update-db process is running (lock: {lock_path}). "
            "Wait for it to finish or delete the lockfile if stale."
        )
    return lock_file


def _release_db_lock(lock_file: IO[Any], lock_path: Path) -> None:
    """Release the exclusive file lock. The lockfile is kept: unlinking it lets two processes lock different inodes."""
    try:
        if sys.platform != "win32":
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()
    except Exception:
        pass


# ---------------------------------------------------------------------------

_ALL_MODULE_NAMES = [
    "fingerprint", "waf", "plugins", "themes", "users", "xmlrpc",
    "rest_api", "misconfigs", "directory_listing", "http_headers",
    "ssl_tls", "debug_exposure", "content_analysis", "auth", "cves", "supply_chain",
    "woocommerce",
    "wp_ecommerce",
    "magecart",
    "webshells",
    "brute_force",
    "timthumb",
    "emergency_scripts",
    "wp_hardening",
    "brute",
    "backups",
    "media",
]


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    jsonl = "jsonl"
    sarif = "sarif"
    csv = "csv"


class FailOn(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    none = "none"


def _build_headers(
    header: list[str], cookie: str | None, http_auth: str | None, vhost: str | None
) -> dict[str, str]:
    """Turn -H/--cookie/--http-auth/--vhost into ScanOptions.headers; BadParameter (exit 2) on any error."""
    headers: dict[str, str] = {}
    seen: dict[str, str] = {}  # lower-case name -> source flag, to reject two sources for one header

    def put(name: str, value: str, source: str) -> None:
        prev = seen.get(name.lower())
        if prev is not None:
            raise typer.BadParameter(f"header {name} is set by both {prev} and {source}")
        seen[name.lower()] = source
        headers[name] = value

    for raw in header:
        name, sep, value = raw.partition(":")
        if not sep or not name.strip():
            raise typer.BadParameter(f"expected 'Name: value', got {raw!r}", param_hint="-H/--header")
        put(name.strip(), value.strip(), "-H")
    if cookie is not None:
        put("Cookie", cookie, "--cookie")
    if http_auth is not None:
        if ":" not in http_auth:
            raise typer.BadParameter("expected USER:PASS", param_hint="--http-auth")
        put("Authorization", "Basic " + base64.b64encode(http_auth.encode()).decode(), "--http-auth")
    if vhost is not None:
        put("Host", vhost, "--vhost")
    try:
        validate_headers(headers)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    return headers


def _parse_slug_list(raw: str | None, flag: str) -> list[str] | None:
    """Parse 'a,b,c' or '@file' (one slug per line, # comments) into validated slugs; BadParameter on error."""
    if raw is None:
        return None
    if raw.startswith("@"):
        path = Path(raw[1:])
        if not path.is_file():
            raise typer.BadParameter(f"file not found: {path}", param_hint=flag)
        items = [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.strip().startswith("#")]
    else:
        items = [s.strip() for s in raw.split(",") if s.strip()]
    bad = [s for s in items if not SLUG_RE.match(s)]
    if bad:
        raise typer.BadParameter(f"invalid slug(s): {', '.join(map(repr, bad[:5]))}", param_hint=flag)
    return list(dict.fromkeys(items))


def _parse_module_options(raw: list[str]) -> dict[str, dict[str, str]]:
    """Parse --module-option values like 'woocommerce:mode=semi-active' into a nested dict."""
    result: dict[str, dict[str, str]] = {}
    for item in raw:
        if ":" not in item:
            continue
        module_name, rest = item.split(":", 1)
        if "=" not in rest:
            continue
        key, value = rest.split("=", 1)
        result.setdefault(module_name.strip(), {})[key.strip()] = value.strip()
    return result


@app.command()
def scan(
    url: str | None = typer.Argument(None, help="Target WordPress URL"),
    targets: str | None = typer.Option(None, "--targets", "-T", help="File with one URL per line"),
    user: str | None = typer.Option(None, "--user", "-u", help="WordPress username"),
    password: str | None = typer.Option(None, "--password", "-p", help="WordPress password"),
    proxy: str | None = typer.Option(None, help="Proxy URL (http://host:port or socks5://host:port)"),
    concurrency: int = typer.Option(10, help="Number of concurrent requests"),
    timeout: int = typer.Option(10, help="Request timeout in seconds", envvar="PLECOST_TIMEOUT"),
    modules: str | None = typer.Option(None, help="Comma-separated list of modules to run"),
    skip_modules: str | None = typer.Option(None, help="Comma-separated list of modules to skip"),
    stealth: bool = typer.Option(False, help="Stealth mode: random UA, slower"),
    aggressive: bool = typer.Option(False, help="Aggressive mode: max concurrency"),
    output: str | None = typer.Option(None, "-o", "--output", help="Save JSON report to file", envvar="PLECOST_OUTPUT"),
    random_user_agent: bool = typer.Option(False, "--random-user-agent", "--rua"),
    verify_ssl: bool = typer.Option(True, help="Verify SSL certificates"),
    force: bool = typer.Option(False, help="Continue even if WordPress not detected"),
    deep: bool = typer.Option(False, "--deep", help="Deep mode: scan full plugin/theme wordlist (default: top 250 plugins, top 50 themes)"),
    quiet: bool = typer.Option(False, help="Only show HIGH and CRITICAL findings"),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Show real-time module progress and findings during scan"),
    db_url: str | None = typer.Option(None, "--db-url", help="CVE database URL (sqlite+aiosqlite:/// or postgresql+asyncpg://)", envvar="PLECOST_DB_URL"),
    module_option: list[str] = typer.Option(
        [],
        "--module-option",
        help=(
            "Module-specific option: MODULE:KEY=VALUE. Can be repeated. "
            "Example: --module-option woocommerce:mode=semi-active"
        ),
    ),
    lang: str | None = typer.Option(None, "--lang", "-L", help="Language for output (en, es). Overrides PLECOST_LANG env var and system locale.", envvar="PLECOST_LANG"),
    brute_force: bool = typer.Option(False, "--brute-force", help="Enable brute force login attacks (requires discovered usernames)"),
    brute_force_defaults: bool = typer.Option(False, "--brute-force-defaults", help="Use built-in password list for brute force (requires --brute-force)"),
    brute_force_wordlist: str | None = typer.Option(None, "--brute-force-wordlist", help="Path to external password wordlist for brute force"),
    brute_force_combine: bool = typer.Option(False, "--brute-force-combine", help="Combine external wordlist with internal password list"),
    fmt: OutputFormat = typer.Option(OutputFormat.terminal, "--format", help="Output format: terminal, json, jsonl, sarif or csv"),
    fail_on: FailOn = typer.Option(FailOn.high, "--fail-on", help="Exit 1 when a finding has at least this severity (none = never)"),
    header: list[str] = typer.Option([], "-H", "--header", help="Extra request header 'Name: value'. Can be repeated."),
    cookie: str | None = typer.Option(None, "--cookie", help="Cookie header value, e.g. 'a=1; b=2' (sent only to the target host)"),
    http_auth: str | None = typer.Option(None, "--http-auth", envvar="PLECOST_HTTP_AUTH", help="HTTP basic auth USER:PASS"),
    vhost: str | None = typer.Option(None, "--vhost", help="Host header to send to the target (virtual host)"),
    user_agent: str = typer.Option(ScanOptions.user_agent, "--user-agent", help="User-Agent header"),
    rate_limit: float | None = typer.Option(None, "--rate-limit", min=0.001, help="Max requests per second to the target"),
    scope: str | None = typer.Option(None, "--scope", help="Comma-separated extra in-scope hosts (e.g. '*.cdn.example.com')"),
    follow_redirects: bool = typer.Option(True, "--follow-redirects/--no-follow-redirects", help="Follow HTTP redirects by default"),
    max_duration: float | None = typer.Option(None, "--max-duration", min=1, help="Stop the scan after this many seconds and return a partial result"),
    brute_force_resume: str | None = typer.Option(None, "--brute-force-resume", help="JSON state file to resume a brute force run"),
    brute_force_multicall: bool = typer.Option(False, "--brute-force-multicall", help="Use xmlrpc system.multicall (only on WordPress < 4.4)"),
    plugins: int | None = typer.Option(None, "--plugins", min=0, help="Probe the N most installed plugins (default 250, all with --deep)"),
    themes: int | None = typer.Option(None, "--themes", min=0, help="Probe the N most installed themes (default 50, all with --deep)"),
    plugin_list: str | None = typer.Option(None, "--plugin-list", help="Probe exactly these plugin slugs: 'a,b,c' or '@file' (one per line); replaces the wordlist"),
    theme_list: str | None = typer.Option(None, "--theme-list", help="Probe exactly these theme slugs: 'a,b,c' or '@file'; replaces the wordlist"),
) -> None:
    """Scan a WordPress site for security vulnerabilities."""
    if lang:
        set_language(lang)
    # Resolve list of URLs to scan
    if targets:
        targets_path = Path(targets)
        if not targets_path.exists():
            console.print(f"[red]Targets file not found: {targets}[/red]")
            raise typer.Exit(2)
        raw_lines = targets_path.read_text().splitlines()
        urls = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith("#")]
        if not urls:
            console.print("[red]Targets file is empty or contains only comments.[/red]")
            raise typer.Exit(2)
    elif url:
        urls = [url]
    else:
        console.print("[red]Error: provide a URL argument or --targets file.[/red]")
        raise typer.Exit(2)

    from plecost.reporters.sarif import MAX_RUNS

    if fmt is OutputFormat.sarif and len(urls) > MAX_RUNS:
        typer.echo(f"--format sarif supports at most {MAX_RUNS} targets per file (GitHub limit); split the targets list.", err=True)
        raise typer.Exit(2)

    headers = _build_headers(header, cookie, http_auth, vhost)
    plugin_slugs = _parse_slug_list(plugin_list, "--plugin-list")
    theme_slugs = _parse_slug_list(theme_list, "--theme-list")

    try:
        uvloop = __import__("uvloop")
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    except ImportError:
        pass

    from plecost.reporters.json_reporter import JSONReporter
    from plecost.reporters.terminal import TerminalReporter, VerboseDisplay
    from plecost.scanner import Scanner

    # Without -o the document owns stdout: everything else goes to stderr.
    doc_on_stdout = fmt is not OutputFormat.terminal and not output
    out = Console(stderr=True) if doc_on_stdout else console
    results = []
    for i, target_url in enumerate(urls):
        if i > 0:
            out.print("\n" + "=" * 80 + "\n")

        opts = ScanOptions(
            url=target_url,
            concurrency=50 if aggressive else concurrency,
            timeout=timeout,
            proxy=proxy,
            modules=modules.split(",") if modules else None,
            skip_modules=skip_modules.split(",") if skip_modules else [],
            credentials=(user, password) if user and password else None,
            stealth=stealth,
            aggressive=aggressive,
            random_user_agent=random_user_agent,
            verify_ssl=verify_ssl,
            force=force,
            deep=deep,
            output=output,
            db_url=db_url,
            module_options=_parse_module_options(module_option),
            brute_force=brute_force,
            brute_force_use_defaults=brute_force_defaults,
            brute_force_wordlist=brute_force_wordlist,
            brute_force_combine=brute_force_combine,
            user_agent=user_agent,
            headers=headers,
            rate_limit=rate_limit,
            scope=[h.strip() for h in scope.split(",") if h.strip()] if scope else [],
            follow_redirects=follow_redirects,
            total_timeout=max_duration,
            brute_force_resume=brute_force_resume,
            brute_force_xmlrpc_multicall=brute_force_multicall,
            http_auth_header=headers.get("Authorization") if http_auth is not None else None,
            plugin_wordlist_size=plugins,
            theme_wordlist_size=themes,
            plugin_slugs=plugin_slugs,
            theme_slugs=theme_slugs,
        )

        if deep:
            typer.echo(
                "[!] Deep mode: mu-plugins PHP probe active. "
                "This sends POST requests to PHP files on the target server. "
                "Only use with explicit authorization.",
                err=doc_on_stdout,
            )

        display = None
        if verbose:
            display = VerboseDisplay(out, module_names=_ALL_MODULE_NAMES)
            display.start()

        try:
            result = asyncio.run(Scanner(
                opts,
                on_module_start=display.on_module_start if display else None,
                on_module_done=display.on_module_done if display else None,
                on_finding=display.on_finding if display else None,
                on_module_progress=display.on_module_progress if display else None,
            ).run())
        except KeyboardInterrupt:
            raise typer.Exit(130)
        finally:
            if display:
                display.stop()
        results.append(result)

        if not doc_on_stdout:
            TerminalReporter(result, console=out, quiet=quiet, verbose=verbose).print()
            if verbose and result.requests_by_module:
                counts = sorted(result.requests_by_module.items(), key=lambda kv: -kv[1])
                out.print(f"[dim]Requests: {sum(result.requests_by_module.values())} total ("
                          + ", ".join(f"{m} {n}" for m, n in counts) + ")[/dim]")

        if fmt is OutputFormat.terminal and output:
            target_output = output
            if len(urls) > 1:
                # Save each result with a suffix
                out_path = Path(output)
                target_output = str(out_path.with_stem(f"{out_path.stem}_{i + 1}"))
            JSONReporter(result).save(target_output)
            out.print(f"\n[green]Report saved to {target_output}[/green]")

    if fmt is not OutputFormat.terminal:
        document = _render_document(fmt, results)
        if output:
            Path(output).write_text(document)
            out.print(f"\n[green]Report saved to {output}[/green]")
        else:
            sys.stdout.write(document)
            sys.stdout.flush()

    raise typer.Exit(_exit_code(results, fail_on))


_SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _exit_code(results: list[ScanResult], fail_on: FailOn) -> int:
    """0 clean, 1 finding at or above --fail-on (wins), 3 target not fully scanned."""
    from plecost.reporters.sarif import is_partial

    if fail_on is not FailOn.none:
        threshold = _SEVERITY_ORDER.index(fail_on.value.upper())
        if any(_SEVERITY_ORDER.index(f.severity.value) >= threshold for r in results for f in r.findings):
            return 1
    return 3 if any(is_partial(r) for r in results) else 0


def _render_document(fmt: OutputFormat, results: list[ScanResult]) -> str:
    import json

    from plecost.reporters.csv_reporter import to_csv
    from plecost.reporters.json_reporter import to_json_multi, to_jsonl
    from plecost.reporters.sarif import to_sarif

    if fmt is OutputFormat.json:
        return to_json_multi(results) + "\n"
    if fmt is OutputFormat.jsonl:
        return to_jsonl(results)
    if fmt is OutputFormat.csv:
        return to_csv(results)
    from importlib.metadata import version

    return json.dumps(to_sarif(results, version("plecost")), indent=2) + "\n"


def _enable_update_logging() -> None:
    """Show update progress (library logs) through the Rich console."""
    import logging

    from rich.logging import RichHandler

    lg = logging.getLogger("plecost.database.update")
    lg.setLevel(logging.INFO)
    if not lg.handlers:
        lg.addHandler(RichHandler(console=console, show_path=False, show_time=False, markup=False))


@app.command("update-db")
def update_db(
    db_url: str | None = typer.Option(
        None,
        "--db-url",
        envvar="PLECOST_DB_URL",
        help="Database URL (sqlite+aiosqlite:/// or postgresql+asyncpg://). Default: sqlite at ~/.plecost/db/plecost.db",
    ),
    github_token: str | None = typer.Option(
        None, "--token", envvar="GITHUB_TOKEN",
        help="GitHub token for higher rate limit on downloads",
    ),
    force_full: bool = typer.Option(
        False, "--force-full",
        help="Force download of full.json even if patches are available",
    ),
    allow_unsigned: bool = typer.Option(
        False, "--allow-unsigned", envvar="PLECOST_DB_ALLOW_UNSIGNED",
        help="Continue when index.json.sig is MISSING (an invalid signature always fails)",
    ),
) -> None:
    """Download and apply CVE database patches from GitHub releases."""
    from plecost.database.update import update_db as run_update
    from plecost.exceptions import PlecostError

    # AC-2 / G-006: reject plain sqlite:// (sync driver) before any DB work
    if db_url and db_url.startswith("sqlite://") and not db_url.startswith("sqlite+aiosqlite://"):
        console.print(
            "[red]Error: Use 'sqlite+aiosqlite://...' instead of 'sqlite://...' "
            "for async SQLite support.[/red]"
        )
        raise typer.Exit(1)

    lock_path: Path | None = None
    if not db_url or db_url.startswith("sqlite"):
        db_path = (
            Path(db_url.replace("sqlite+aiosqlite:///", "")) if db_url
            else Path.home() / ".plecost" / "db" / "plecost.db"
        )
        db_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = db_path.with_suffix(".lock")

    try:
        uvloop = __import__("uvloop")
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    except ImportError:
        pass

    # AC-1 / G-024: SQLite also keeps an exclusive file lock (PostgreSQL relies on the DB lease)
    lock_file: IO[Any] | None = None
    if lock_path is not None:
        try:
            lock_file = _acquire_db_lock(lock_path)
        except RuntimeError as exc:
            console.print(f"[red]Error: {exc}[/red]")
            raise typer.Exit(1)
    _enable_update_logging()
    try:
        res = asyncio.run(run_update(db_url, github_token, force_full, allow_unsigned))
    except PlecostError as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise typer.Exit(1)
    finally:
        if lock_file is not None and lock_path is not None:
            _release_db_lock(lock_file, lock_path)

    if res.updated:
        console.print(
            f"[green]CVE database updated ({res.db_url_kind}): full_loaded={res.full_loaded}, "
            f"patches={res.patches_applied}, upserted={res.upserted}, deleted={res.deleted}, "
            f"last_patch={res.last_patch_date}[/green]"
        )
    else:
        console.print("[green]CVE database is already up to date.[/green]")


@app.command("db-status")
def db_status_cmd(
    db_url: str | None = typer.Option(
        None, "--db-url", envvar="PLECOST_DB_URL", help="Database URL. Default: sqlite at ~/.plecost/db/plecost.db",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the status as JSON"),
) -> None:
    """Show the state of the local CVE database."""
    import dataclasses
    import json

    from plecost.database.update import db_status

    status = asyncio.run(db_status(db_url))
    if as_json:
        typer.echo(json.dumps(dataclasses.asdict(status)))
        return
    if not status.available:
        console.print(f"[yellow]CVE database not available: {status.error or 'empty'}[/yellow]")
        return
    console.print(
        f"[green]CVE database available[/green]: {status.vuln_count} vulns, "
        f"last_patch={status.last_patch_date}, index_checksum={status.index_checksum}"
    )


modules_app = typer.Typer(help="Manage scanner modules.")
app.add_typer(modules_app, name="modules")


@modules_app.command("list")
def modules_list(
    lang: str | None = typer.Option(None, "--lang", "-L", help="Language for output (en, es).", envvar="PLECOST_LANG"),
) -> None:
    """List all available scanner modules."""
    if lang:
        set_language(lang)
    from rich.table import Table
    table = Table(title=t("cli.modules.table_title"))
    table.add_column(t("cli.modules.column_module"), style="cyan")
    table.add_column(t("cli.modules.column_depends_on"))
    table.add_column(t("cli.modules.column_description"))
    deps = {
        "fingerprint": "—", "waf": "—",
        "plugins": "fingerprint", "themes": "fingerprint",
        "users": "fingerprint", "xmlrpc": "fingerprint",
        "rest_api": "fingerprint", "misconfigs": "fingerprint",
        "directory_listing": "fingerprint", "http_headers": "fingerprint",
        "ssl_tls": "fingerprint", "debug_exposure": "fingerprint",
        "content_analysis": "fingerprint", "auth": "fingerprint",
        "cves": "plugins, themes",
        "woocommerce": "fingerprint",
        "wp_ecommerce": "fingerprint",
        "magecart": "fingerprint, woocommerce, wp_ecommerce",
        "brute_force": "users",
        "backups": "fingerprint", "media": "fingerprint",
    }
    for name in _ALL_MODULE_NAMES:
        desc = t(f"cli.modules.descriptions.{name}")
        table.add_row(name, deps.get(name, "—"), desc)
    console.print(table)




@app.command("explain")
def explain(
    finding_id: str = typer.Argument(..., help="Finding ID (e.g. PC-XMLRPC-002)"),
    lang: str | None = typer.Option(None, "--lang", "-L", help="Language for output (en, es).", envvar="PLECOST_LANG"),
) -> None:
    """Show detailed information and remediation for a finding ID."""
    if lang:
        set_language(lang)
    from rich.panel import Panel
    fid = finding_id.upper()
    if fid not in _FINDINGS_REGISTRY:
        console.print(f"[red]Unknown finding ID: {fid}[/red]")
        console.print("[dim]Run 'plecost modules list' to see available modules.[/dim]")
        raise typer.Exit(1)
    info = _FINDINGS_REGISTRY[fid]
    key = _finding_key(fid)
    title = t(f"findings.{key}.title")
    description = t(f"findings.{key}.description")
    remediation = t(f"findings.{key}.remediation")
    sev_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "white"}
    color = sev_colors.get(info["severity"], "white")
    console.print(Panel(
        f"[bold]{title}[/bold]\n\n"
        f"[dim]{t('cli.explain.severity')}:[/dim] [{color}]{info['severity']}[/{color}]\n"
        f"[dim]{t('cli.explain.remediation_id')}:[/dim] {info['remediation_id']}\n\n"
        f"[bold]{t('cli.explain.description')}:[/bold]\n{description}\n\n"
        f"[bold]{t('cli.explain.remediation')}:[/bold]\n[green]{remediation}[/green]" +
        ("\n\n[bold]{refs}:[/bold]\n".format(refs=t('cli.explain.references')) + "\n".join(f"- {r}" for r in info['references']) if info['references'] else ""),
        title=f"[bold]{fid}[/bold]",
        border_style=color,
    ))


if __name__ == "__main__":
    app()
