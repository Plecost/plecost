# Output formats

`plecost scan --format terminal|json|jsonl|sarif|csv`. Samples below come from a real run (`plecost scan https://example.com --modules fingerprint,misconfigs --fail-on none`) against a mocked WordPress that serves a generator tag and a readable `wp-config.php`; long lists are trimmed and marked `...`. Field names are those of `plecost/models.py` and `plecost/reporters/`.

Common behaviour:

- Without `-o`, stdout holds only the document; progress and warnings go to stderr. With `-o FILE`, the document is written to the file.
- `terminal` with `-o FILE` prints the Rich report and also saves the JSON document there (several targets: `FILE_1`, `FILE_2`, ...).
- The exit code does not depend on the format (see [ci.md](ci.md#exit-codes)).
- Finding IDs (`PC-<MODULE>-<NNN>`) and field names are stable; text is translated with `--lang`.

## Terminal (`--format terminal`, the default)

Three levels, same data:

| Flag | Output |
|------|--------|
| (none) | Compact: header panel, severity summary, detected plugins and themes, then one line per finding (`ID`, severity, title). CVEs are grouped per component, one line each, with `fixed in <version>` when known. The footer says: `Full details: plecost explain <ID>, -v, or --format json` |
| `--quiet` | Compact, only HIGH and CRITICAL findings |
| `-v` | Live module progress during the scan, then the full detail of every finding, and `requests_by_module` |

With `-o FILE` the terminal report is also saved as JSON (see below). Whatever the level, the JSON, JSONL, SARIF and CSV documents are never filtered.

## JSON (`--format json`)

One target gives one object, several targets give an array of objects. The authoritative field-by-field reference is [json-output-format.md](json-output-format.md); this is the shape.

| Field | Type | Notes |
|-------|------|-------|
| `scan_id` | string | UUID of the run |
| `url` | string | Target, userinfo removed |
| `timestamp` | string | ISO 8601 |
| `duration_seconds` | number | |
| `is_wordpress` | boolean | |
| `wordpress_version` | string or null | |
| `plugins` | array | `slug`, `version`, `latest_version`, `url`, `outdated`, `abandoned`, `vulns[]`, `wporg_status` (`listed`, `not_listed`, `closed` or null) |
| `themes` | array | `slug`, `version`, `latest_version`, `url`, `outdated`, `active`, `vulns[]` |
| `users` | array | `id`, `username`, `display_name`, `source` |
| `waf_detected` | string or null | |
| `findings` | array | see below |
| `summary` | object | `critical`, `high`, `medium`, `low`, `info` counts |
| `blocked` | boolean | The pre-flight probe got HTTP 403; no module ran |
| `woocommerce`, `wp_ecommerce`, `magecart` | object or null | Module summaries |
| `cve_status` | string | `ok`, `unavailable` or `empty` |
| `cve_db_date` | string or null | Date of the last applied database patch |
| `cve_error` | string or null | |
| `errors` | array | `module`, `target`, `error`, `kind` (`network`, `timeout`, `exception`, `blocked`, `out_of_scope`) |
| `coverage` | object | Per module: `status` (`completed`, `failed`, `timed_out`, `skipped`), `checked`, `failed` |
| `timed_out` | boolean | `--max-duration` cut the scan; the result is partial |
| `requests_by_module` | object | Requests sent to the target per module name (`plugins`, ...; `core` = outside any module, including the pre-flight probe); the values sum to the scan's total |
| `findings_by_category` | object | Same finding objects grouped by `category` (added by the reporter) |

A finding:

| Field | Type | Notes |
|-------|------|-------|
| `id` | string | `PC-MCFG-001` |
| `remediation_id` | string | `REM-MCFG-001` |
| `title`, `description`, `remediation` | string | Translated |
| `severity` | string | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `category` | string | Derived from the ID, for example `credentials_exposed` |
| `module` | string | |
| `evidence` | object | Human-readable strings and numbers; `evidence.url` is the URL that proved it |
| `references` | array of strings | |
| `cvss`, `cvss_score` | number or null | `cvss_score` is the deprecated alias of `cvss` |
| `cvss_vector` | string or null | Not stored in the CVE database, usually null |
| `cve_id`, `affected_range`, `fixed_version` | string or null | CVE findings |
| `component`, `component_type`, `installed_version` | string or null | Plugin or theme slug (or `wordpress`), `plugin`/`theme`/`core` |
| `has_exploit`, `kev` | boolean | `kev` = listed in the CISA Known Exploited Vulnerabilities catalog |
| `epss` | number or null | Probability 0..1, CVE findings only |
| `exploit_refs` | array of strings | Public exploit links, at most 5 |

Sample (trimmed):

```json
{
  "scan_id": "62ee68ca-fcbf-4b52-875b-404e2438daf8",
  "url": "https://example.com",
  "is_wordpress": true,
  "wordpress_version": "6.4.2",
  "findings": [
    {
      "id": "PC-MCFG-001",
      "remediation_id": "REM-MCFG-001",
      "title": "wp-config.php is publicly accessible",
      "severity": "CRITICAL",
      "evidence": {"url": "https://example.com/wp-config.php", "status_code": 200, "body_size": 38},
      "category": "credentials_exposed",
      "module": "misconfigs",
      "cve_id": null, "has_exploit": false, "kev": false, "epss": null, "exploit_refs": []
    }
  ],
  "summary": {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0},
  "blocked": false,
  "cve_status": "ok",
  "cve_db_date": "2026-09-16",
  "errors": [],
  "coverage": {"fingerprint": {"status": "completed", "checked": 0, "failed": 0},
               "waf": {"status": "skipped", "checked": 0, "failed": 0}},
  "timed_out": false,
  "requests_by_module": {"core": 2, "fingerprint": 1, "misconfigs": 21},
  "findings_by_category": {"credentials_exposed": ["..."], "version_disclosure": ["..."]}
}
```

## JSONL (`--format jsonl`)

One compact JSON object per target per line, each exactly the object above (including `findings_by_category`). Use it for log pipelines and for scanning many targets: `jq -c '{url, summary}'`.

## SARIF (`--format sarif`)

SARIF 2.1.0 (`$schema` `https://json.schemastore.org/sarif-2.1.0.json`), for GitHub code scanning and other SARIF viewers.

- One `run` per fully scanned target. A target that was blocked (403 pre-flight), out of scope or timed out gets no run, so an empty run cannot close its open alerts upstream.
- At most 20 targets per file, because GitHub rejects more runs. With more targets and `--format sarif`, the CLI prints an error and exits 2 before scanning anything.
- `automationDetails.id` is `plecost/<host>/` (`plecost/<host>-2/` for a repeated host), so each target is its own category.
- `tool.driver`: `name` `Plecost`, `version`, `informationUri`, and `rules[]`, one per distinct finding ID.
- Rule: `id`, `shortDescription.text` (title), `fullDescription.text`, `help.text` (remediation), `helpUri` (first reference), `defaultConfiguration.level`, `properties.tags` (`security` plus the category) and `properties.security-severity` (the CVSS score, or 9.5 / 8.0 / 5.5 / 2.0 for CRITICAL / HIGH / MEDIUM / LOW when there is none; INFO has none).
- Level mapping: CRITICAL and HIGH are `error`, MEDIUM is `warning`, LOW and INFO are `note`.
- Result: `ruleId`, `ruleIndex`, `level`, `message.text` (title and description, capped at 2000 characters), one `location` whose `artifactLocation.uri` is the relative `host/path` of the evidence URL (GitHub rejects absolute non-`file` URIs) and `region.startLine` 1, `partialFingerprints` (`plecost/v1` and `primaryLocationLineHash`, a hash of target, ID, component and URI, stable between runs) and `properties` (`severity`, `category`, `module`, `url`, and when present `cve_id`, `cvss`, `kev`, `has_exploit`, `epss`, `exploit_refs`, `component`, `component_type`, `installed_version`, `fixed_version`).
- Run: `invocations[0].executionSuccessful`, and `properties` with `target`, `scan_id`, `wordpress_version`, `cve_db_date`.

Sample (one result, trimmed):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "Plecost", "informationUri": "https://github.com/Plecost/plecost",
      "rules": [{
        "id": "PC-WP-001",
        "shortDescription": {"text": "WordPress version disclosed via meta generator tag"},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "version_disclosure"], "security-severity": "2.0"},
        "helpUri": "https://wordpress.org/support/article/hardening-wordpress/"
      }]}},
    "automationDetails": {"id": "plecost/example.com/"},
    "invocations": [{"executionSuccessful": true}],
    "properties": {"target": "https://example.com", "wordpress_version": "6.4.2", "cve_db_date": "2026-09-16"},
    "results": [{
      "ruleId": "PC-WP-001", "ruleIndex": 0, "level": "note",
      "message": {"text": "WordPress version disclosed via meta generator tag. WordPress version 6.4.2 found in meta generator tag."},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "example.com/"}, "region": {"startLine": 1}}}],
      "partialFingerprints": {"plecost/v1": "842efedd4d680780fb35e0b3951330ae"},
      "properties": {"severity": "LOW", "category": "version_disclosure", "module": "fingerprint",
                     "url": "https://example.com/", "kev": false, "has_exploit": false}
    }]
  }]
}
```

(`tool.driver.version`, `scan_id`, the rest of the rule and the second fingerprint are omitted here.)

## CSV (`--format csv`)

One row per finding, header always present, `\r\n` line endings, targets one after another. Columns, in order:

`target`, `scan_id`, `timestamp`, `finding_id`, `remediation_id`, `severity`, `category`, `module`, `title`, `component_type`, `component`, `installed_version`, `affected_range`, `fixed_version`, `cve_id`, `cvss`, `kev`, `has_exploit`, `epss`, `exploit_refs`, `references`, `evidence_url`, `description`, `remediation`

- Booleans are `true`/`false`; null is an empty cell; list fields (`exploit_refs`, `references`) are joined with a space.
- A cell that starts with `=`, `+`, `-`, `@`, tab or carriage return gets a leading `'` so a spreadsheet does not run it as a formula (titles can come from the target's HTML).

Sample row (columns after `title` trimmed):

```csv
target,scan_id,timestamp,finding_id,remediation_id,severity,category,module,title,...
https://example.com,69e9e293-601f-46be-abbe-94ab598662bf,2026-12-19T22:31:42.762473,PC-MCFG-001,REM-MCFG-001,CRITICAL,credentials_exposed,misconfigs,wp-config.php is publicly accessible,...
```

## Terminal (`--format terminal`, default)

A Rich report: header (URL, scan ID, duration, WordPress version), a severity summary table, a findings table (`ID`, `Severity`, `Title`, `Module`) and one panel per finding with description, evidence, remediation and references. `--quiet` keeps only HIGH and CRITICAL; `-v` shows module progress and findings while the scan runs.
