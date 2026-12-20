import importlib.util

import pytest

from plecost.database import engine as engine_mod


def test_postgres_url_without_asyncpg_says_how_to_install(monkeypatch: pytest.MonkeyPatch) -> None:
    real = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "asyncpg" else real(name, *a))
    with pytest.raises(ModuleNotFoundError, match=r'pip install "plecost\[postgres\]"'):
        engine_mod.make_engine("postgresql+asyncpg://u:p@localhost/plecost")
