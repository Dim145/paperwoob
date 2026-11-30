"""API tokens (ES-04, EF-81).

A token is ``pwb_`` + 8 hexadecimal characters + ``_`` + 256 random bits in
URL-safe base64: ``pwb_1a2b3c4d_<43 characters>``. The first part (the
``prefix`` column) identifies it in the interface, in the audit trail and in
secret scanners; only the SHA-256 of the whole token is stored. Tokens have
256 bits of entropy, so a fast hash is enough: there is nothing to guess.
Comparisons are made in constant time, and an unknown prefix costs the same
comparison as a known one.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.db.models import ApiToken
from paperwoob.enums import ApiTokenScope

PREFIX: Final = "pwb_"
_FORMAT: Final = re.compile(r"^(pwb_[0-9a-f]{8})_[A-Za-z0-9_-]{43}\Z")
MAX_NAME: Final = 100
MAX_TOKENS: Final = 50
#: Compared against when the prefix is unknown, so timing reveals nothing.
_DUMMY_HASH: Final = hashlib.sha256(b"paperwoob-unknown-token").hexdigest()


class TokenError(ValueError):
    """The token cannot be created."""


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def create(
    session: Session, name: str, *, actor: str, scope: ApiTokenScope = ApiTokenScope.SYNC
) -> tuple[ApiToken, str]:
    """A new token; the clear value is returned once and never stored. Flushes."""
    name = " ".join(name.split())[:MAX_NAME]
    if not name:
        raise TokenError("name")
    active = session.scalars(select(ApiToken).where(ApiToken.revoked_at.is_(None))).all()
    if len(active) >= MAX_TOKENS:
        raise TokenError("too_many")
    while True:
        prefix = PREFIX + secrets.token_hex(4)
        if session.scalar(select(ApiToken.id).where(ApiToken.prefix == prefix)) is None:
            break
    token = f"{prefix}_{secrets.token_urlsafe(32)}"
    row = ApiToken(name=name, prefix=prefix, token_hash=_hash(token), scope=scope)
    session.add(row)
    session.flush()
    audit.record(session, "api.token_created", actor=actor, target=prefix, details={"name": name})
    return row, token


def revoke(session: Session, token_id: int, *, actor: str) -> bool:
    row = session.get(ApiToken, token_id)
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = datetime.now(UTC)
    audit.record(session, "api.token_revoked", actor=actor, target=row.prefix)
    return True


def listing(session: Session) -> list[ApiToken]:
    return list(session.scalars(select(ApiToken).order_by(ApiToken.id.desc())))


def verify(session: Session, token: str, scope: ApiTokenScope) -> ApiToken | None:
    """The active token with ``scope`` matching ``token``, or None."""
    match = _FORMAT.match(token or "")
    row = None
    if match is not None:
        row = session.scalar(select(ApiToken).where(ApiToken.prefix == match[1]))
    expected = row.token_hash if row is not None else _DUMMY_HASH
    candidate = _hash(token) if match is not None else _hash("")
    if not hmac.compare_digest(expected, candidate) or row is None:
        return None
    if row.revoked_at is not None or row.scope is not scope:
        return None
    row.last_used_at = datetime.now(UTC)
    return row
