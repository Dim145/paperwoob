"""Layout and checks of the persistent data directory (spec 6.2, CT-04, WM-03).

``/data`` holds the SQLite database and every woob directory. Nothing else in
the container is writable except ``/tmp`` (tmpfs). paperwoob never ``chown``s
anything: that would require Linux capabilities.
"""

from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from paperwoob.constants import DEFAULT_UID


class StorageError(Exception):
    """The data directory is missing or not writable. The message is for operators."""


@dataclass(frozen=True, slots=True)
class WoobPaths:
    """Every directory woob may use, pinned under ``/data/woob`` (WM-03)."""

    root: Path
    workdir: Path
    datadir: Path
    archives: Path

    @classmethod
    def under(cls, data_dir: Path) -> WoobPaths:
        root = data_dir / "woob"
        return cls(
            root=root,
            workdir=root / "workdir",
            datadir=root / "datadir",
            archives=root / "archives",
        )

    def all(self) -> tuple[Path, ...]:
        return (self.root, self.workdir, self.datadir, self.archives)


def _ownership_hint(data_dir: Path) -> str:
    uid, gid = os.getuid(), os.getgid()
    return (
        f"paperwoob runs as uid={uid} gid={gid} and needs to write to {data_dir}.\n"
        f"On the host, give the mounted directory to that user, for example:\n"
        f"      sudo chown -R {uid}:{gid} ./data && sudo chmod 700 ./data\n"
        f"(the image default user is {DEFAULT_UID}:{DEFAULT_UID}; "
        f"another one can be chosen with Compose's `user:` directive)."
    )


def check_data_dir(data_dir: Path) -> None:
    """Fail with an actionable message if ``data_dir`` is not usable."""
    if not data_dir.is_dir():
        raise StorageError(
            f"The data directory {data_dir} does not exist. Mount a volume on it, "
            f"e.g. `volumes: [./data:{data_dir}]`.\n{_ownership_hint(data_dir)}"
        )
    try:
        with tempfile.NamedTemporaryFile(dir=data_dir, prefix=".write-test-"):
            pass
    except OSError as exc:
        raise StorageError(
            f"The data directory {data_dir} is not writable ({exc.strerror}).\n"
            f"{_ownership_hint(data_dir)}"
        ) from exc


def prepare_data_dir(data_dir: Path) -> WoobPaths:
    """Create the private sub-directories (mode 0700) and return woob's paths."""
    check_data_dir(data_dir)
    paths = WoobPaths.under(data_dir)
    for directory in paths.all():
        directory.mkdir(mode=0o700, exist_ok=True)
        # mkdir's mode is filtered by the umask and ignored if the directory
        # already exists: enforce it explicitly.
        current = stat.S_IMODE(directory.stat().st_mode)
        if current != 0o700:
            directory.chmod(0o700)
    return paths


def write_private(path: Path, data: bytes) -> None:
    """Write ``data`` atomically to ``path`` (mode 0600, parent created 0700)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        Path(tmp).replace(path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
