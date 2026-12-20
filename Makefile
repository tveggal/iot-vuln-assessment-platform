.PHONY: install test lint init

install:
	python -m pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check src tests

init:
	python -m vuln_assess init-db
