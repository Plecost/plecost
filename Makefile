PYTHON ?= python3

.PHONY: typecheck check server-cov
typecheck:
	$(PYTHON) -m mypy --strict plecost/ tools/

check: typecheck
	$(PYTHON) -m ruff check plecost/ tools/

server-cov:
	$(PYTHON) -m pytest tests/server --cov --cov-branch --cov-report=term-missing --cov-fail-under=100 -q
