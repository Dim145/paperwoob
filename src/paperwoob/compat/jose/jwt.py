"""Unverified JWT reading only (see the package docstring)."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any, NoReturn

from .exceptions import JWTError

#: Tokens larger than this are refused (they come from websites).
_MAX_TOKEN = 64 * 1024


def _segment(token: str | bytes, index: int) -> dict[str, Any]:
    if isinstance(token, bytes):
        token = token.decode("ascii", "replace")
    if not isinstance(token, str) or len(token) > _MAX_TOKEN:
        raise JWTError("Invalid token type or size")
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Not enough segments")
    raw = parts[index]
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        value = json.loads(decoded)
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise JWTError("Invalid token encoding") from exc
    if not isinstance(value, dict):
        raise JWTError("Invalid token content")
    return value


def get_unverified_header(token: str | bytes) -> dict[str, Any]:
    return _segment(token, 0)


def get_unverified_headers(token: str | bytes) -> dict[str, Any]:
    return _segment(token, 0)


def get_unverified_claims(token: str | bytes) -> dict[str, Any]:
    return _segment(token, 1)


def _unsupported(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise JWTError(
        "signature verification and signing are not available: paperwoob ships a "
        "minimal 'jose' (see docs/woob-notes.md)"
    )


decode = _unsupported
encode = _unsupported
