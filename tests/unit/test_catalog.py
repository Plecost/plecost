from plecost import CatalogEntry, get_catalog
from plecost.models import Finding, Severity


def test_catalog_en_matches_registry_and_es_is_translated():
    en, es = get_catalog("en"), get_catalog("es")
    assert en.keys() == es.keys() and "PC-WP-001" in en
    assert isinstance(en["PC-WP-001"], CatalogEntry)
    assert en["PC-BRU-008"].title != es["PC-BRU-008"].title
    assert es["PC-BRU-008"].severity == en["PC-BRU-008"].severity == "INFO"
    assert en["PC-WP-001"].remediation_id == "REM-WP-001"


def test_catalog_unknown_lang_falls_back_to_english():
    assert get_catalog("xx")["PC-WP-001"].title == get_catalog("en")["PC-WP-001"].title


def test_finding_cve_fields_default_to_empty():
    f = Finding(id="PC-WP-001", remediation_id="R", title="t", severity=Severity.LOW,
                description="d", evidence={}, remediation="r", references=[],
                cvss_score=None, module="m")
    assert f.cve_id is None and f.has_exploit is False and f.kev is False
