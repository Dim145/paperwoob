"""Wrappers that keep secret values out of reprs, logs and tracebacks.

A secret wrapped in :class:`Secret` or :class:`MasterKey` only reveals its
value through an explicit method call, so an accidental ``print``, f-string,
``logging`` call or ``repr`` in a traceback never shows it.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from typing import Final

_MASK: Final = "**********"

#: Size of a master key, in bytes (AES-256).
MASTER_KEY_SIZE: Final = 32


class Secret:
    """A string secret (API token, URL with credentials...)."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        """Return the clear value. Call this only where the value is used."""
        return self._value

    def __repr__(self) -> str:
        return f"Secret('{_MASK}')"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(self._value.encode(), other._value.encode())

    def __hash__(self) -> int:
        # Secrets are not meant to be used as dict keys or set members.
        raise TypeError("Secret is unhashable")

    def __reduce__(self) -> str | tuple[object, ...]:
        raise TypeError("Secret cannot be pickled")


class MasterKey:
    """A 32-byte master key (ES-01, ES-02)."""

    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        if len(raw) != MASTER_KEY_SIZE:
            raise ValueError(f"a master key must be exactly {MASTER_KEY_SIZE} bytes")
        self._raw = raw

    @classmethod
    def from_base64(cls, encoded: str) -> MasterKey:
        """Decode a standard base64 key, as printed by ``generate-key``."""
        try:
            raw = base64.b64decode(encoded.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("the key is not valid base64") from exc
        if len(raw) != MASTER_KEY_SIZE:
            raise ValueError(f"the key decodes to {len(raw)} bytes, {MASTER_KEY_SIZE} are required")
        return cls(raw)

    def reveal(self) -> bytes:
        """Return the raw key bytes. Only the vault may call this."""
        return self._raw

    def to_base64(self) -> str:
        return base64.b64encode(self._raw).decode("ascii")

    def __repr__(self) -> str:
        return f"MasterKey('{_MASK}')"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MasterKey):
            return NotImplemented
        return hmac.compare_digest(self._raw, other._raw)

    def __hash__(self) -> int:
        raise TypeError("MasterKey is unhashable")

    def __reduce__(self) -> str | tuple[object, ...]:
        raise TypeError("MasterKey cannot be pickled")
