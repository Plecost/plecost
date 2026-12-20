PYTHON ?= python3

.PHONY: typecheck check server-cov
typecheck:
	$(PYTHON) -m mypy --strict plecost/ tools/ tests/server/ tests/e2e/

check: typecheck server-cov
	$(PYTHON) -m ruff check plecost/ tools/ tests/server/ tests/e2e/

server-cov:
	$(PYTHON) -m pytest tests/server --cov --cov-branch --cov-report=term-missing --cov-fail-under=100 -q
