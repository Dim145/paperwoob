"""In-memory rate limiting with progressive blocking (ES-23).

paperwoob runs as a single process, so the state lives in memory: a restart
clears it, which an attacker cannot trigger from the network. The same
limits apply to existing and unknown user names, so that blocking reveals
nothing about which accounts exist.

After ``free_failures`` failures in a row, every new failure blocks the key
for twice as long as the previous one (1 s, 2 s, 4 s...) up to ``max_block``.
A success resets the key.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

_MAX_KEYS: Final = 10_000


@dataclass(slots=True)
class _State:
    failures: int = 0
    blocked_until: float = 0.0
    last_seen: float = 0.0


class RateLimiter:
    def __init__(
        self,
        *,
        free_failures: int = 5,
        max_block: float = 900.0,
        forget_after: float = 3600.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.free_failures = free_failures
        self.max_block = max_block
        self.forget_after = forget_after
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._states: OrderedDict[tuple[str, str], _State] = OrderedDict()

    def _get(self, key: tuple[str, str], now: float) -> _State:
        state = self._states.get(key)
        if state is not None and now - state.last_seen > self.forget_after:
            state = None
        if state is None:
            state = _State(last_seen=now)
            self._states[key] = state
            while len(self._states) > _MAX_KEYS:
                self._states.popitem(last=False)
        self._states.move_to_end(key)
        return state

    def retry_after(self, *keys: tuple[str, str]) -> float:
        """Seconds before any of ``keys`` may be tried again (0 when allowed)."""
        now = self._clock()
        with self._lock:
            waits = [
                self._states[k].blocked_until - now
                for k in keys
                if k in self._states and self._states[k].blocked_until > now
            ]
        return max(waits, default=0.0)

    def failure(self, *keys: tuple[str, str]) -> None:
        now = self._clock()
        with self._lock:
            for key in keys:
                state = self._get(key, now)
                state.failures += 1
                state.last_seen = now
                excess = state.failures - self.free_failures
                if excess > 0:
                    block = min(float(2 ** min(excess - 1, 20)), self.max_block)
                    state.blocked_until = max(state.blocked_until, now + block)

    def success(self, *keys: tuple[str, str]) -> None:
        with self._lock:
            for key in keys:
                self._states.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._states.clear()
