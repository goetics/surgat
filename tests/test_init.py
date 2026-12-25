"""Repository smoke tests."""

from __future__ import annotations

import surgat


def test_package_version() -> None:
    assert isinstance(surgat.__version__, str)
    assert surgat.__version__
