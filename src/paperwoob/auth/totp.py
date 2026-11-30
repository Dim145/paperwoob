"""TOTP (RFC 6238, through ``pyotp``) and recovery codes (ES-04, ES-20).

* The TOTP secret has 160 random bits; it is stored encrypted (vault, AUTH).
* A code is accepted for the current 30-second step and the previous/next
  one (clock drift), and never twice: the last accepted step is stored.
* Recovery codes carry 100 random bits each, so a plain SHA-256 stored in the
  database cannot be brute-forced offline; each one works once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Final

import pyotp
import segno
from pyotp.exceptions import OTPVerificationError

ISSUER: Final = "paperwoob"
VALID_WINDOW: Final = 1
RECOVERY_CODE_COUNT: Final = 10
_RECOVERY_ALPHABET: Final = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
_RECOVERY_GROUPS: Final = 4
_RECOVERY_GROUP_SIZE: Final = 5  # 20 characters from 31 symbols: ~99 bits
_CODE_RE: Final = re.compile(r"^\d{6}\Z")


def new_secret() -> str:
    """160 random bits, base32 without padding (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def provisioning_uri(secret: str, account_label: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_label, issuer_name=ISSUER)


def qr_data_uri(uri: str) -> str:
    """An SVG data URI (allowed by the CSP's ``img-src 'self' data:``)."""
    return str(segno.make(uri, error="m").svg_data_uri(scale=5, border=2))


def normalise_code(code: str) -> str:
    return re.sub(r"\s+", "", code)


def verify(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the matched time step, or None. Steps up to ``last_step`` are refused."""
    code = normalise_code(code)
    if not _CODE_RE.fullmatch(code):
        return None
    try:
        step = pyotp.TOTP(secret).verify_and_get_timecode(code, valid_window=VALID_WINDOW)
    except OTPVerificationError:
        return None
    if last_step is not None and step <= last_step:
        return None
    return int(step)


# --------------------------------------------------------------------------- recovery codes


@dataclass(frozen=True, slots=True)
class RecoveryCodes:
    #: Shown once to the user.
    codes: list[str]
    #: Stored.
    hashes: list[str]


def _canonical(code: str) -> str:
    return re.sub(r"[\s-]+", "", code).upper()


def _digest(code: str) -> str:
    return hashlib.sha256(_canonical(code).encode("ascii", "replace")).hexdigest()


def new_recovery_codes() -> RecoveryCodes:
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        chars = "".join(
            secrets.choice(_RECOVERY_ALPHABET)
            for _ in range(_RECOVERY_GROUPS * _RECOVERY_GROUP_SIZE)
        )
        size = _RECOVERY_GROUP_SIZE
        codes.append("-".join(chars[i : i + size] for i in range(0, len(chars), size)))
    return RecoveryCodes(codes, [_digest(code) for code in codes])


def looks_like_recovery_code(code: str) -> bool:
    return len(_canonical(code)) == _RECOVERY_GROUPS * _RECOVERY_GROUP_SIZE


def consume_recovery_code(hashes: list[str], code: str) -> list[str] | None:
    """Return the remaining hashes if ``code`` is valid (it is removed), else None.

    Every stored hash is compared, in constant time, whatever the match."""
    candidate = _digest(code)
    match = None
    for stored in hashes:
        if hmac.compare_digest(stored, candidate):
            match = stored
    if match is None:
        return None
    return [h for h in hashes if h != match]
