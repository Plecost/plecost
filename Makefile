# Strict scope: the public API and the internal engine. Grow this list, never add overrides.
PYTHON ?= python3
STRICT_SCOPE = plecost/__init__.py plecost/models.py plecost/scanner.py plecost/exceptions.py \
	plecost/i18n.py plecost/engine plecost/database plecost/modules/base.py \
	plecost/modules/_wordlist.py plecost/modules/cves.py plecost/reporters/json_reporter.py

.PHONY: typecheck check
typecheck:
	$(PYTHON) -m mypy --strict $(STRICT_SCOPE)
	$(PYTHON) -m mypy plecost/ --ignore-missing-imports

check: typecheck
	$(PYTHON) -m ruff check plecost/
