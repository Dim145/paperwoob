"""Start a trusted binary of the image confined (used for ``gpgv``, CT-02, ES-14).

``gpgv`` parses untrusted signatures in the container of the main process.
This launcher applies resource limits and Landlock to itself, then replaces
itself with the program: the program can only read the system directories
and the given files, write to one private directory, and cannot open any TCP
connection (Landlock ABI 4+).

    python -m paperwoob.sandbox.confined_exec MODE WRITABLE_DIR [READ_ONLY...] -- PROGRAM ARGS...

``MODE`` follows ``PAPERWOOB_WORKER_SANDBOX``: ``auto``, ``required`` (exit
126 when Landlock is unavailable) or ``off``. Called with a single thread
(a fresh interpreter), as Landlock requires.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Final

from paperwoob.sandbox import landlock
from paperwoob.sandbox.limits import Limits, apply_limits

UNAVAILABLE_EXIT: Final = 126
_SYSTEM_READ_ONLY: Final = ("/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache")
_LIMITS: Final = Limits(
    memory_bytes=512 * 1024**2,
    cpu_seconds=60,
    max_file_bytes=1024**2,
    max_open_files=64,
)


def main(argv: list[str]) -> int:
    try:
        separator = argv.index("--")
        mode, writable, *read_only = argv[:separator]
        command = argv[separator + 1 :]
    except ValueError:
        sys.stderr.write("usage: MODE WRITABLE_DIR [READ_ONLY...] -- PROGRAM ARGS...\n")
        return 2
    if mode not in {"auto", "required", "off"} or not command:
        sys.stderr.write("invalid arguments\n")
        return 2
    apply_limits(_LIMITS)
    status = landlock.Status(abi=0)
    if mode != "off":
        status = landlock.restrict_self(
            landlock.Policy(
                read_only=(
                    *(Path(p) for p in _SYSTEM_READ_ONLY),
                    Path(command[0]),
                    *(Path(p) for p in read_only),
                ),
                read_write_dirs=(Path(writable),),
                read_write_files=(Path(os.devnull),),
                connect_ports=frozenset(),
            )
        )
    if mode == "required" and not status.applied:
        sys.stderr.write("Landlock is required but not available on this kernel\n")
        return UNAVAILABLE_EXIT
    os.execv(command[0], command)  # noqa: S606  # nosec B606


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
