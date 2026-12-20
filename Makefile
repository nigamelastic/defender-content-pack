.PHONY: install lint format format-check type test validate catalog audit check

install:
	pip install -e ".[dev]"

lint:
	ruff check src tests

format:
	ruff format src tests

format-check:
	ruff format --check src tests

type:
	mypy --strict src

test:
	pytest -q

validate:
	python -m contentpack validate rules/

catalog:
	python -m contentpack index --out CATALOG.md

audit:
	pip-audit --progress-spinner off

check: lint format-check type test validate
