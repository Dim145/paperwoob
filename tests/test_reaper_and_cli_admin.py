from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from paperwoob.cli import main as _main
from paperwoob.reaper import _parse_stat, reap_orphans, zombie_children

sys.path.insert(0, str(Path(__file__).parent / "woob_modules"))

# --------------------------------------------------------------------------- reaper (CT-10)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("123 (python) Z 1 123 123", ("Z", 1)),
        ("42 (weird) name (x)) S 7 42", ("S", 7)),
        ("garbage", None),
    ],
)
def test_parse_stat(text: str, expected: tuple[str, int] | None) -> None:
    assert _parse_stat(text) == expected


def test_zombie_children_from_fake_proc(tmp_path: Path) -> None:
    for pid, state, ppid in ((10, "Z", 1), (11, "S", 1), (12, "Z", 99)):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "stat").write_text(f"{pid} (x) {state} {ppid} 0")
    (tmp_path / "self").mkdir()
    assert zombie_children(1, tmp_path) == [10]


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs /proc")
def test_orphan_zombies_are_reaped_but_not_workers() -> None:
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    deadline = time.monotonic() + 10
    while process.pid not in zombie_children(os.getpid()) and time.monotonic() < deadline:
        time.sleep(0.05)
    # Tracked as a live worker: left alone.
    assert reap_orphans(lambda: {process.pid}) == 0
    assert process.pid in zombie_children(os.getpid())
    # Untracked: reaped.
    assert reap_orphans(set) == 1
    assert process.pid not in zombie_children(os.getpid())
    process.returncode = 0  # already reaped above


# --------------------------------------------------------------------------- admin CLI

_ENV: dict[str, str] = {}


def main(argv: list[str]) -> int:
    """Each CLI run is its own process in real life: it scrubs secrets from the
    environment once loaded, so restore them before every call."""
    os.environ.update(_ENV)
    return _main(argv)


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, base_env: dict[str, str]) -> dict[str, str]:
    for key, value in base_env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES", "true")
    _ENV.clear()
    _ENV.update(base_env)
    return base_env


def test_cli_account_lifecycle(
    cli_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": f"pw-{fake_login}")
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
            ]
        )
        == 0
    )
    assert main(["account", "list"]) == 0
    assert "Phone\tpaperwoob_fake\tnew" in capsys.readouterr().out
    out = tmp_path / "out"
    assert main(["sync", "Phone", "--output", str(out), *mods, "--non-interactive"]) == 0
    assert "imported=3" in capsys.readouterr().out
    assert len(list(out.rglob("*.pdf"))) == 3
    assert main(["account", "check", "Phone", *mods]) == 0
    assert main(["account", "remove", "Phone", "--yes"]) == 0
    capsys.readouterr()
    assert main(["account", "list"]) == 0
    assert "Phone" not in capsys.readouterr().out


def test_cli_refuses_secret_on_command_line(
    cli_env: dict[str, str], capsys: pytest.CaptureFixture[str], fake_modules: Path
) -> None:
    code = main(
        [
            "account",
            "add",
            "Phone",
            "--module",
            "paperwoob_fake",
            "--modules-dir",
            str(fake_modules),
            "--param",
            "login=alice",
            "--param",
            "password=on-the-command-line",
        ]
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "never passed on the command line" in err
    assert "on-the-command-line" not in err


def test_cli_unsigned_modules_refused(
    monkeypatch: pytest.MonkeyPatch,
    base_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
) -> None:
    for key, value in base_env.items():
        monkeypatch.setenv(key, value)
    _ENV.clear()
    _ENV.update(base_env)
    assert main(["module", "describe", "paperwoob_fake", "--modules-dir", str(fake_modules)]) == 1
    assert "ALLOW_UNSIGNED_REPOSITORIES" in capsys.readouterr().err


def test_cli_rotate_key(
    monkeypatch: pytest.MonkeyPatch,
    base_env: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
    fake_login: str,
) -> None:
    from paperwoob.cli import generate_key

    for key, value in base_env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES", "true")
    _ENV.clear()
    _ENV.update(base_env)
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": f"pw-{fake_login}")
    assert (
        main(
            [
                "account",
                "add",
                "Phone",
                "--module",
                "paperwoob_fake",
                "--modules-dir",
                str(fake_modules),
                "--param",
                f"login={fake_login}",
            ]
        )
        == 0
    )
    old = base_env["PAPERWOOB_SECRET_KEY"]
    new = generate_key()
    monkeypatch.setenv("PAPERWOOB_SECRET_KEY", f"{new},{old}")
    _ENV["PAPERWOOB_SECRET_KEY"] = f"{new},{old}"
    assert main(["rotate-key"]) == 0
    assert "Re-encrypted 1 value(s)" in capsys.readouterr().out
    # The old key is no longer needed.
    monkeypatch.setenv("PAPERWOOB_SECRET_KEY", new)
    _ENV["PAPERWOOB_SECRET_KEY"] = new
    assert main(["account", "check", "Phone", "--modules-dir", str(fake_modules)]) == 0


def test_healthcheck_fast_path_does_not_import_the_app() -> None:
    code = (
        "import sys; from paperwoob.cli import main; main(['healthcheck']); "
        "print('sqlalchemy' in sys.modules, 'woob' in sys.modules)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": "src", "PAPERWOOB_PORT": "1"},
        check=False,
    )
    assert result.stdout.strip() == "False False"


def test_cli_refuses_empty_required_secret(
    cli_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": "")
    code = main(
        [
            "account",
            "add",
            "Phone",
            "--module",
            "paperwoob_fake",
            "--modules-dir",
            str(fake_modules),
            "--param",
            "login=alice",
        ]
    )
    assert code == 1
    assert "'password' is required" in capsys.readouterr().err


def test_cli_ask_secret_is_validated_but_not_stored(
    cli_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": f"pw-{fake_login}")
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
                "--ask-secret",
                "password",
            ]
        )
        == 0
    )
    db = Path(cli_env["PAPERWOOB_DATA_DIR"]) / "paperwoob.db"
    assert f"pw-{fake_login}".encode() not in db.read_bytes()
    # A synchronisation prompts for it again.
    assert main(["sync", "Phone", "--output", str(tmp_path / "o"), *mods, "--non-interactive"]) == 0
