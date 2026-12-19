"""CLI output formats through the real Scanner against a respx WordPress."""
import csv
import io
import json
from pathlib import Path

import httpx
import jsonschema
import respx
from typer.testing import CliRunner

from plecost.cli import app

runner = CliRunner()
SCHEMA = json.loads((Path(__file__).parent.parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())
HOME = '<meta name="generator" content="WordPress 6.4.2"/>'


def _scan(*extra):
    with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(200, text=HOME))
        respx.get("https://example.com/wp-config.php").mock(
            return_value=httpx.Response(200, text="<?php define('DB_PASSWORD', 'secret');")
        )
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(404))
        return runner.invoke(app, ["scan", "https://example.com", "--modules", "fingerprint,misconfigs", *extra])


def test_sarif_stdout_valid_and_exit_1():
    r = _scan("--format", "sarif")
    assert r.exit_code == 1  # PC-MCFG-001 is CRITICAL
    doc = json.loads(r.stdout)  # stdout holds only the document
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    run = doc["runs"][0]
    assert run["automationDetails"]["id"] == "plecost/example.com/"
    assert any(x["ruleId"] == "PC-MCFG-001" for x in run["results"])


def test_csv_and_jsonl_stdout():
    r = _scan("--format", "csv", "--fail-on", "none")
    assert r.exit_code == 0
    rows = list(csv.DictReader(io.StringIO(r.stdout, newline="")))
    assert any(x["finding_id"] == "PC-MCFG-001" and x["target"] == "https://example.com" for x in rows)
    r = _scan("--format", "jsonl", "--fail-on", "none")
    assert json.loads(r.stdout.strip())["is_wordpress"] is True


def test_blocked_target_exit_3_and_no_sarif_run():
    with respx.mock:
        respx.route(url__regex=r".*").mock(return_value=httpx.Response(403))
        r = runner.invoke(app, ["scan", "https://example.com", "--format", "sarif"])
    assert r.exit_code == 3
    assert json.loads(r.stdout)["runs"] == []
