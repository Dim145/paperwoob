"""CLI: ``paperwoob module refresh|list|install`` against a fake official repository."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
import respx

from module_repo import FakeRepository, FakeVerifier
from paperwoob.cli import main
from paperwoob.modules import gpg

OFFICIAL = "https://updates.woob.tech/3/main/"


@pytest.fixture
def official(monkeypatch: pytest.MonkeyPatch, base_env: dict[str, str]) -> Iterator[FakeRepository]:
    fake = FakeRepository(base=OFFICIAL)
    verifier = FakeVerifier()
    monkeypatch.setattr(gpg.GpgvVerifier, "locate", classmethod(lambda cls, *_args: verifier))
    with respx.mock(assert_all_called=False) as router:
        router.route(host="updates.woob.tech").mock(side_effect=fake.handle)
        yield fake


def test_module_commands(
    official: FakeRepository,
    base_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env = {**base_env, "PAPERWOOB_WOOB_KEYRING_FINGERPRINT": official.pin}

    def cli(*args: str) -> int:
        # The CLI removes secrets from the environment once read.
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        return main(list(args))

    official.add("franceconnect", capabilities=("CapProfile",))
    official.add("ameli", dependencies=("franceconnect",))
    official.add("future", woob_spec="~=4.0")

    assert cli("module", "list") == 1
    assert "catalogue is empty" in capsys.readouterr().err

    assert cli("module", "install", "ameli") == 0
    output = capsys.readouterr().out
    assert "install: franceconnect - -> 202611300000" in output
    assert "install: ameli - -> 202611300000" in output

    assert cli("module", "refresh") == 0
    assert "3 modules, 2 compatible with woob 3.7" in capsys.readouterr().out

    assert cli("module", "list") == 0
    listing = capsys.readouterr().out
    assert "up_to_date (202611300000, auto)" in listing
    assert "needs woob ~=4.0" in listing
    assert "franceconnect" in listing  # installed, although without documents

    official.keyring = b"replaced keyring"
    assert cli("module", "refresh") == 1
    assert "keyring refused" in capsys.readouterr().err
