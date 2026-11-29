"""Shared fixtures. Keys and tokens are generated per test run, never committed."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine

from paperwoob.cli import generate_key
from paperwoob.config import Settings, load_settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import upgrade_to_head
from paperwoob.logging_setup import registry


@pytest.fixture
def master_key() -> str:
    return generate_key()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    path = tmp_path / "data"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def base_env(master_key: str, data_dir: Path) -> dict[str, str]:
    return {
        "PAPERWOOB_SECRET_KEY": master_key,
        "PAPERWOOB_DATA_DIR": str(data_dir),
    }


@pytest.fixture
def settings(base_env: dict[str, str]) -> Settings:
    return load_settings(base_env)


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    engine = create_db_engine(settings.database_path)
    upgrade_to_head(engine)
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    yield
    registry.unregister(*registry.snapshot())
