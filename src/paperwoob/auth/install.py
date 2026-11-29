"""One-time installation token (EF-01).

As long as no administrator exists, the setup wizard requires a token that is
only shown in the container logs: another machine of the network cannot take
over a fresh instance before its owner. The token is valid for one hour and
for one use; an expired token is replaced (and logged again) on demand.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
from collections.abc import Callable
from typing import Final

logger = logging.getLogger(__name__)

VALIDITY_SECONDS: Final = 3600.0
#: 16 symbols from a 31-letter alphabet: about 79 bits.
_ALPHABET: Final = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_GROUPS: Final = 4
_GROUP_SIZE: Final = 4


def _canonical(token: str) -> str:
    return "".join(ch for ch in token.upper() if ch.isalnum())


class InstallToken:
    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._token: str | None = None
        self._created = 0.0

    def _generate(self) -> str:
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(_GROUPS * _GROUP_SIZE))
        token = "-".join(raw[i : i + _GROUP_SIZE] for i in range(0, len(raw), _GROUP_SIZE))
        self._token, self._created = token, self._clock()
        # EF-01: shown in the logs on purpose; it is useless once used or expired.
        logger.warning(
            "No administrator yet. Open the web interface and enter this installation "
            "token (valid for one hour, single use): %s",
            token,
        )
        return token

    def ensure(self) -> None:
        """Generate (and log) a token if there is no valid one."""
        with self._lock:
            if self._token is None or self._expired():
                self._generate()

    def _expired(self) -> bool:
        return self._clock() - self._created >= VALIDITY_SECONDS

    def consume(self, candidate: str) -> bool:
        """Check ``candidate`` in constant time; a valid token is used up."""
        with self._lock:
            if self._token is None or self._expired():
                return False
            expected = _canonical(self._token).encode()
            given = _canonical(candidate[:64]).encode()
            if not hmac.compare_digest(expected, given):
                return False
            self._token = None
            return True

    def discard(self) -> None:
        with self._lock:
            self._token = None
