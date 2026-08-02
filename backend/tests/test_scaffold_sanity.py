"""Phase 1 sanity check: confirms pytest runs correctly inside the repo's
.venv and that the backend package structure is importable. Later phases
replace/extend this with real model/API/agent tests.
"""
import app  # noqa: F401  (confirms the backend package is importable)


def test_backend_package_importable():
    assert app is not None


def test_sanity_math():
    assert 1 + 1 == 2
