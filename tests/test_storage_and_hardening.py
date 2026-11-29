from __future__ import annotations

import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from paperwoob.hardening import make_non_dumpable
from paperwoob.storage import StorageError, WoobPaths, check_data_dir, prepare_data_dir


def test_prepare_creates_private_woob_directories(data_dir: Path) -> None:
    paths = prepare_data_dir(data_dir)
    assert paths == WoobPaths.under(data_dir)
    for directory in paths.all():
        assert directory.is_dir()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert directory.is_relative_to(data_dir / "woob")


def test_prepare_fixes_loose_permissions(data_dir: Path) -> None:
    (data_dir / "woob").mkdir(mode=0o755)
    (data_dir / "woob").chmod(0o755)
    prepare_data_dir(data_dir)
    assert stat.S_IMODE((data_dir / "woob").stat().st_mode) == 0o700


def test_missing_data_dir(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="does not exist"):
        check_data_dir(tmp_path / "nope")


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permissions")
def test_unwritable_data_dir_explains_the_fix(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        with pytest.raises(StorageError) as info:
            check_data_dir(locked)
    finally:
        locked.chmod(0o700)
    message = str(info.value)
    assert "not writable" in message
    assert f"chown -R {os.getuid()}:{os.getgid()}" in message


def test_disable_core_dumps_in_subprocess() -> None:
    code = textwrap.dedent(
        """
        import resource
        from paperwoob.hardening import disable_core_dumps
        assert disable_core_dumps()
        assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
        """
    )
    subprocess.run(
        [sys.executable, "-c", code], check=True, env={**os.environ, "PYTHONPATH": "src"}
    )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="prctl is Linux-only")
def test_non_dumpable_in_subprocess() -> None:
    code = textwrap.dedent(
        """
        import ctypes
        from paperwoob.hardening import make_non_dumpable
        assert make_non_dumpable()
        libc = ctypes.CDLL(None)
        assert libc.prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE
        """
    )
    subprocess.run(
        [sys.executable, "-c", code], check=True, env={**os.environ, "PYTHONPATH": "src"}
    )


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="non-Linux behaviour")
def test_non_dumpable_is_a_noop_elsewhere() -> None:
    assert make_non_dumpable() is False
