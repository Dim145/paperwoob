"""Short-lived server-side state referenced by a random cookie value.

Used between two steps of a flow (password then TOTP, installation token then
administrator creation, TOTP enrolment): the browser only holds an opaque
256-bit key, the data stays in memory and expires on its own.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Final

_MAX_ENTRIES: Final = 1000


class TTLStore[V]:
    def __init__(self, ttl: float, clock: Callable[[], float] | None = None) -> None:
        self.ttl = ttl
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[float, V]] = OrderedDict()

    def put(self, value: V) -> str:
        key = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            self._items[key] = (self._clock() + self.ttl, value)
            while len(self._items) > _MAX_ENTRIES:
                self._items.popitem(last=False)
        return key

    def get(self, key: str | None) -> V | None:
        if not key or len(key) > 128:
            return None
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return None
            expires, value = item
            if self._clock() >= expires:
                del self._items[key]
                return None
            return value

    def pop(self, key: str | None) -> V | None:
        value = self.get(key)
        if value is not None and key is not None:
            with self._lock:
                self._items.pop(key, None)
        return value

    def _purge(self) -> None:
        now = self._clock()
        for key in [k for k, (expires, _) in self._items.items() if expires <= now]:
            del self._items[key]
