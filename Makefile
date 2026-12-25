.PHONY: check fmt

VENV_BIN := .venv/bin
PYTHON := $(VENV_BIN)/python
PYTEST := $(VENV_BIN)/pytest
RUFF := $(VENV_BIN)/ruff
MYPY := $(VENV_BIN)/mypy

check:
	$(RUFF) check src tests
	$(RUFF) format --check src tests
	$(MYPY) src
	$(PYTEST) -q

fmt:
	$(RUFF) check --fix src tests
	$(RUFF) format src tests
