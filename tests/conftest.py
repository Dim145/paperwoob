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


# --------------------------------------------------------------------------- J1: workers

FAKE_MODULES = Path(__file__).resolve().parent / "woob_modules"


@pytest.fixture
def fake_modules() -> Path:
    return FAKE_MODULES


@pytest.fixture
def unsigned_settings(base_env: dict[str, str]) -> Settings:
    """Settings allowing the local (unsigned) fake module directory."""
    return load_settings({**base_env, "PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES": "true"})


@pytest.fixture
def fake_login() -> str:
    import secrets

    return "user" + secrets.token_hex(4)


# --------------------------------------------------------------------------- J3: web interface


class TotpClock:
    """pyotp's clock, advanced by one 30-second step for every code generated:
    tests can log in several times without waiting (codes are single-use)."""

    def __init__(self) -> None:
        import time

        self.value = time.time()

    def time(self) -> float:
        return self.value

    def code(self, secret: str) -> str:
        import pyotp

        self.value += 30
        return str(pyotp.TOTP(secret).at(self.value))


@pytest.fixture
def totp_clock(monkeypatch: pytest.MonkeyPatch) -> TotpClock:
    import pyotp.totp

    clock = TotpClock()
    monkeypatch.setattr(pyotp.totp, "time", clock)
    return clock
