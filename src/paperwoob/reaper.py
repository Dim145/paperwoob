"""Reaping of orphaned processes when paperwoob is PID 1 (CT-10).

The image runs Python directly as PID 1, without an init (ES-13). Workers are
reaped by their ``Popen`` object, but a process a module may have started
(and that outlived its worker) is re-parented to PID 1 and must be reaped
here, or it would stay a zombie.

A blind ``waitpid(-1)`` would steal the exit status of workers still tracked
by ``subprocess``; the reaper therefore only waits for zombie children that
are not live workers, found through ``/proc``.
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger(__name__)


def _parse_stat(text: str) -> tuple[str, int] | None:
    """Return (state, ppid) from ``/proc/<pid>/stat``; ``comm`` may hold spaces or parens."""
    end = text.rfind(")")
    if end == -1:
        return None
    fields = text[end + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return fields[0], int(fields[1])
    except ValueError:
        return None


def zombie_children(parent: int, proc: Path = Path("/proc")) -> list[int]:
    zombies: list[int] = []
    try:
        entries = list(proc.iterdir())
    except OSError:
        return zombies
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            parsed = _parse_stat((entry / "stat").read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if parsed and parsed[0] == "Z" and parsed[1] == parent:
            zombies.append(int(entry.name))
    return zombies


def reap_orphans(tracked: Callable[[], set[int]], proc: Path = Path("/proc")) -> int:
    """Reap zombie children that are not tracked workers. Returns how many."""
    reaped = 0
    live_workers = tracked()
    for pid in zombie_children(os.getpid(), proc):
        if pid in live_workers:
            continue
        with contextlib.suppress(ChildProcessError):
            if os.waitpid(pid, os.WNOHANG)[0] == pid:
                reaped += 1
    return reaped


class OrphanReaper:
    """Background thread calling :func:`reap_orphans` periodically."""

    def __init__(self, tracked: Callable[[], set[int]], interval: float = 10.0) -> None:
        self._tracked = tracked
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="orphan-reaper", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=self._interval + 1)

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                count = reap_orphans(self._tracked)
            except Exception:  # pragma: no cover - never let the reaper die
                logger.exception("orphan reaper failed")
                continue
            if count:
                logger.info("reaped %d orphaned process(es)", count)
