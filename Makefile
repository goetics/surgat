.PHONY: check

PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
PYTEST := $(if $(wildcard .venv/bin/pytest),.venv/bin/pytest,pytest)

check:
	$(PYTHON) -c "import pathlib, tomllib; tomllib.loads(pathlib.Path('pyproject.toml').read_text(encoding='utf-8'))"
	$(PYTHON) -m compileall -q src tests
	PYTHONPATH=src $(PYTEST) -q
