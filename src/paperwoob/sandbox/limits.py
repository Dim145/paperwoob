"""Resource limits a worker applies to itself before loading any module (ES-12)."""

from __future__ import annotations

import contextlib
import resource
from dataclasses import dataclass

from paperwoob.hardening import disable_core_dumps, make_non_dumpable


@dataclass(frozen=True, slots=True)
class Limits:
    memory_bytes: int
    cpu_seconds: int
    max_file_bytes: int
    max_open_files: int = 256


@dataclass(frozen=True, slots=True)
class LimitsReport:
    core_dumps_disabled: bool
    non_dumpable: bool
    memory: bool
    cpu: bool
    file_size: bool
    open_files: bool


def _set(limit: int, value: int) -> bool:
    try:
        _, hard = resource.getrlimit(limit)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(limit, (value, value))
    except (ValueError, OSError):
        return False
    return True


def apply_limits(limits: Limits) -> LimitsReport:
    """Apply every limit; report which ones the platform accepted.

    Non-dumpable also protects the secrets of this worker from the other
    workers, which run under the same UID.
    """
    non_dumpable = False
    with contextlib.suppress(OSError):
        non_dumpable = make_non_dumpable()
    return LimitsReport(
        core_dumps_disabled=disable_core_dumps(),
        non_dumpable=non_dumpable,
        memory=_set(resource.RLIMIT_AS, limits.memory_bytes),
        cpu=_set(resource.RLIMIT_CPU, limits.cpu_seconds),
        file_size=_set(resource.RLIMIT_FSIZE, limits.max_file_bytes),
        open_files=_set(resource.RLIMIT_NOFILE, limits.max_open_files),
    )
