"""Process-level hardening of the main process (ES-12, ES-13, CT-10).

These calls run as early as possible in ``serve``: before the configuration
(and therefore the master key) is read.
"""

from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import resource
import sys
from dataclasses import dataclass
from typing import Final

logger = logging.getLogger(__name__)

_PR_GET_DUMPABLE: Final = 3
_PR_SET_DUMPABLE: Final = 4


@dataclass(frozen=True, slots=True)
class HardeningReport:
    non_dumpable: bool
    core_dumps_disabled: bool


def _is_linux() -> bool:
    # A function (not an inline ``sys.platform`` test) so that type checkers do
    # not consider one of the branches unreachable on the developer's platform.
    return sys.platform.startswith("linux")


def _prctl(option: int, arg2: int = 0) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    result: int = libc.prctl(option, arg2, 0, 0, 0)
    if result < 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    return result


def make_non_dumpable() -> bool:
    """Mark the process non-dumpable (ES-13).

    Other processes running under the same UID (the workers) can then neither
    ptrace it nor read ``/proc/<pid>/environ`` or ``/proc/<pid>/mem``.
    Returns ``False`` on non-Linux platforms (development only).
    """
    if not _is_linux():
        return False
    _prctl(_PR_SET_DUMPABLE, 0)
    if _prctl(_PR_GET_DUMPABLE) != 0:
        raise OSError("PR_SET_DUMPABLE did not take effect")
    return True


def make_non_dumpable_best_effort() -> None:
    """Same as :func:`make_non_dumpable` but never raises (used at import time)."""
    with contextlib.suppress(OSError):
        make_non_dumpable()


def disable_core_dumps() -> bool:
    """Set ``RLIMIT_CORE`` to 0 so that no secret can end up in a core file."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        return False
    return True


def harden_process() -> HardeningReport:
    """Apply every main-process protection. Fails closed on Linux."""
    # Files and directories created by paperwoob are private to its user.
    os.umask(0o077)
    report = HardeningReport(
        non_dumpable=make_non_dumpable(),
        core_dumps_disabled=disable_core_dumps(),
    )
    if _is_linux() and not report.core_dumps_disabled:
        raise OSError("could not disable core dumps (RLIMIT_CORE)")
    return report
