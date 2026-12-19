PYTHON ?= python3

.PHONY: typecheck check
typecheck:
	$(PYTHON) -m mypy --strict plecost/ tools/

check: typecheck
	$(PYTHON) -m ruff check plecost/ tools/
