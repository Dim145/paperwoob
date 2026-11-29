from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx

from fake_paperless import BASE, TOKEN, FakePaperless
from paperwoob.cli import main as _main

_ENV: dict[str, str] = {}


def main(argv: list[str]) -> int:
    os.environ.update(_ENV)  # each real CLI run is its own process (secrets scrubbed)
    return _main(argv)


@pytest.fixture
def fake() -> Iterator[FakePaperless]:
    paperless = FakePaperless()
    with respx.mock(assert_all_called=False) as router:
        paperless.install(router)
        yield paperless


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, base_env: dict[str, str]) -> dict[str, str]:
    values = {**base_env, "PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES": "true"}
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    _ENV.clear()
    _ENV.update(values)
    return values


def test_configure_check_and_list(
    env: dict[str, str],
    fake: FakePaperless,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["paperless", "check"]) == 1
    assert "not configured" in capsys.readouterr().err
    monkeypatch.setattr("getpass.getpass", lambda _p="": TOKEN)
    assert main(["paperless", "configure", "--url", BASE]) == 0
    db = Path(env["PAPERWOOB_DATA_DIR"]) / "paperwoob.db"
    assert TOKEN.encode() not in db.read_bytes()  # stored encrypted
    assert main(["paperless", "check"]) == 0
    out = capsys.readouterr().out
    assert "Paperless-ngx 3.5.1" in out and "can be used" in out
    assert main(["paperless", "list", "custom-fields"]) == 0
    assert "Amount\tmonetary" in capsys.readouterr().out


def test_env_configuration_is_locked(
    env: dict[str, str], fake: FakePaperless, capsys: pytest.CaptureFixture[str]
) -> None:
    _ENV.update({"PAPERWOOB_PAPERLESS_URL": BASE, "PAPERWOOB_PAPERLESS_TOKEN": TOKEN})
    assert main(["paperless", "configure", "--url", BASE]) == 1
    assert "environment" in capsys.readouterr().err
    assert main(["paperless", "check"]) == 0


def test_admin_token_check_warns(
    env: dict[str, str], fake: FakePaperless, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.superuser = True
    _ENV.update({"PAPERWOOB_PAPERLESS_URL": BASE, "PAPERWOOB_PAPERLESS_TOKEN": TOKEN})
    assert main(["paperless", "check"]) == 0
    assert "administration rights" in capsys.readouterr().out


def test_classify_and_sync_to_paperless(
    env: dict[str, str],
    fake: FakePaperless,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
    fake_login: str,
) -> None:
    _ENV.update({"PAPERWOOB_PAPERLESS_URL": BASE, "PAPERWOOB_PAPERLESS_TOKEN": TOKEN})
    monkeypatch.setattr("getpass.getpass", lambda _p="": f"pw-{fake_login}")
    mods = ["--modules-dir", str(fake_modules)]
    assert (
        main(
            [
                "account",
                "add",
                "Phone",
                "--module",
                "paperwoob_fake",
                *mods,
                "--param",
                f"login={fake_login}",
                "--param",
                "documents=2",
            ]
        )
        == 0
    )
    assert main(["mapping", "type-set", "bill", "Invoice"]) == 0
    assert main(["mapping", "field-set", "total_price", "Amount"]) == 0
    assert (
        main(
            [
                "classify",
                "Phone",
                "--correspondent",
                "Bouygues Telecom",
                "--create-missing",
                "--tag",
                "Invoices",
                "--title",
                "{date:%Y-%m} {account}",
            ]
        )
        == 0
    )
    assert (
        "correspondents",
        {"name": "Bouygues Telecom", "matching_algorithm": 0},
    ) in fake.created_objects
    capsys.readouterr()
    assert main(["sync", "Phone", *mods, "--non-interactive", "--wait", "5"]) == 0
    out = capsys.readouterr().out
    assert "uploaded=2" in out and "imported=2" in out
    assert fake.uploads[0].fields["title"] == ["2025-12 Phone"]
    assert fake.uploads[0].fields["correspondent"] == ["2"]


@pytest.mark.parametrize("template", ["{label.__class__}", "{0}", "{label!r}", "{date:{label}}"])
def test_classify_refuses_unsafe_templates(
    env: dict[str, str], capsys: pytest.CaptureFixture[str], template: str
) -> None:
    assert main(["classify", "Phone", "--title", template]) == 1
    assert "error:" in capsys.readouterr().err
