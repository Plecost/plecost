"""Catalog <-> modules consistency: literal Finding(id=, severity=) must match the catalog,
and every catalog ID must be emitted by some module or be marked as retired."""
import ast
import re
from pathlib import Path

from plecost.catalog import get_catalog

MODULES = Path(__file__).resolve().parents[2] / "plecost"

# Severity is computed at runtime for these, so the catalog value is only a default.
DYNAMIC_SEVERITY = {"PC-BRU-001", "PC-PLG-003", "PC-WSH-300"}
RETIRED_MARK = "Not emitted"


def _literal_findings() -> list[tuple[str, str, str]]:
    out = []
    for path in sorted(MODULES.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Finding"):
                continue
            kw = {k.arg: k.value for k in node.keywords}
            fid, sev = kw.get("id"), kw.get("severity")
            if (isinstance(fid, ast.Constant) and isinstance(sev, ast.Attribute)
                    and getattr(sev.value, "id", "") == "Severity"):
                out.append((fid.value, sev.attr, f"{path.name}:{node.lineno}"))
    return out


def test_literal_severity_matches_catalog() -> None:
    cat = get_catalog()
    bad = [
        f"{where}: {fid} emits {sev}, catalog says {cat[fid].severity}"
        for fid, sev, where in _literal_findings()
        if fid in cat and fid not in DYNAMIC_SEVERITY and cat[fid].severity != sev
    ]
    assert not bad, "\n".join(bad)


def test_every_catalog_id_is_emitted_or_retired() -> None:
    emitted = set(re.findall(r"PC-[A-Z]+-\d+", "".join(
        p.read_text() for p in MODULES.rglob("*.py") if p.name not in {"catalog.py", "models.py"})))
    orphans = [
        fid for fid, e in get_catalog().items()
        if fid not in emitted and RETIRED_MARK not in e.description
    ]
    assert not orphans, f"neither emitted nor marked '{RETIRED_MARK}': {orphans}"
