"""Administrator passwords: argon2id hashing (ES-04) and strength rules (EF-02).

The strength rules are deliberately simple and explainable: a minimum length,
an embedded list of common passwords (with the usual decorations removed),
no repetition and no user name. They never call an external service.
"""

from __future__ import annotations

import gzip
import re
import string
from enum import StrEnum
from functools import cache
from importlib import resources
from typing import Final

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LENGTH: Final = 12
#: Bounds argon2 input; far beyond any password manager default.
MAX_LENGTH: Final = 512

#: argon2id with the library defaults (RFC 9106 low-memory profile: t=3,
#: m=64 MiB, p=4), which ``check_needs_rehash`` follows when they change.
_HASHER: Final = PasswordHasher()

_DECORATIONS: Final = string.digits + string.punctuation + " "
_LEET: Final = str.maketrans("@4310$5!7", "aaeiosstt")


class Weakness(StrEnum):
    TOO_SHORT = "too_short"
    TOO_LONG = "too_long"
    COMMON = "common"
    REPETITIVE = "repetitive"
    CONTAINS_USERNAME = "contains_username"


@cache
def _dummy_hash() -> str:
    """Verified when the user name is unknown, so that timing does not reveal it."""
    return _HASHER.hash("paperwoob-dummy-password-for-timing")


@cache
def _common_passwords() -> frozenset[str]:
    data = resources.files("paperwoob.auth").joinpath("common-passwords.txt.gz").read_bytes()
    return frozenset(gzip.decompress(data).decode("utf-8").split())


def _is_repetitive(password: str) -> bool:
    if len(set(password)) <= 3:
        return True
    # "abcabcabcabc", "passwordpassword": a short pattern repeated.
    return re.fullmatch(r"(.{1,8}?)\1+", password) is not None


def weaknesses(password: str, username: str = "") -> list[Weakness]:
    """Return the reasons why ``password`` is refused (empty when acceptable)."""
    if len(password) < MIN_LENGTH:
        return [Weakness.TOO_SHORT]
    if len(password) > MAX_LENGTH:
        return [Weakness.TOO_LONG]
    problems: list[Weakness] = []
    lowered = password.lower()
    common = _common_passwords()
    core = lowered.strip(_DECORATIONS)
    candidates = {lowered, core, core.translate(_LEET), lowered.replace(" ", "")}
    if any(c in common for c in candidates) or len(core) < 4:
        problems.append(Weakness.COMMON)
    if _is_repetitive(lowered):
        problems.append(Weakness.REPETITIVE)
    name = username.strip().lower()
    if (len(name) >= 3 and name in lowered) or "paperwoob" in lowered:
        problems.append(Weakness.CONTAINS_USERNAME)
    return problems


def hash_password(password: str) -> str:
    if len(password) > MAX_LENGTH:
        raise ValueError("password too long")
    return _HASHER.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    """Constant-time verification; also burns the same time when there is no hash."""
    if len(password) > MAX_LENGTH:
        password = password[:MAX_LENGTH]
    try:
        if stored_hash is None:
            _HASHER.verify(_dummy_hash(), password + "\x00")
            return False
        return _HASHER.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True
