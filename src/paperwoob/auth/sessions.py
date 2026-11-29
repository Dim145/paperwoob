"""Server-side web sessions (ES-22) and recent re-authentication (ES-24).

The browser only holds a random 256-bit token; the database stores its
SHA-256. A session ends after ``PAPERWOOB_SESSION_IDLE_TIMEOUT`` without
activity or ``PAPERWOOB_SESSION_MAX_AGE`` after creation, whichever comes
first, and can be revoked from the security page.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from paperwoob.db.models import WebSession

#: ES-24: a sensitive action needs a re-authentication younger than this.
REAUTH_VALIDITY: Final = timedelta(minutes=5)
#: last_seen_at is written at most this often (fewer writes, same security).
_TOUCH_INTERVAL: Final = timedelta(seconds=30)
_USER_AGENT_MAX: Final = 512


def _now() -> datetime:
    return datetime.now(UTC)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


def create(
    db: Session,
    user_id: int,
    *,
    ip: str | None,
    user_agent: str | None,
    max_age: timedelta,
    reauthenticated: bool = True,
) -> tuple[str, WebSession]:
    """Create a session; returns the token for the cookie (never stored)."""
    purge_expired(db)
    token = secrets.token_urlsafe(32)
    now = _now()
    row = WebSession(
        id_hash=token_hash(token),
        user_id=user_id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + max_age,
        ip=ip,
        user_agent=(user_agent or "")[:_USER_AGENT_MAX] or None,
        # Logging in counts as a fresh authentication.
        reauth_at=now if reauthenticated else None,
    )
    db.add(row)
    db.flush()
    return token, row


def lookup(db: Session, token: str | None, *, idle_timeout: timedelta) -> WebSession | None:
    """The live session for ``token``, or None (expired sessions are deleted)."""
    if not token or len(token) > 128:
        return None
    row = db.get(WebSession, token_hash(token))
    if row is None:
        return None
    now = _now()
    if now >= row.expires_at or now - row.last_seen_at >= idle_timeout:
        db.delete(row)
        db.flush()
        return None
    if now - row.last_seen_at >= _TOUCH_INTERVAL:
        row.last_seen_at = now
        db.flush()
    return row


def revoke(db: Session, id_hash: str) -> bool:
    row = db.get(WebSession, id_hash)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def revoke_others(db: Session, user_id: int, keep: str | None) -> int:
    """Revoke every session of ``user_id`` except ``keep`` (after a password change)."""
    rows = db.scalars(select(WebSession).where(WebSession.user_id == user_id)).all()
    count = 0
    for row in rows:
        if row.id_hash != keep:
            db.delete(row)
            count += 1
    db.flush()
    return count


def for_user(db: Session, user_id: int) -> list[WebSession]:
    now = _now()
    rows = db.scalars(
        select(WebSession)
        .where(WebSession.user_id == user_id, WebSession.expires_at > now)
        .order_by(WebSession.last_seen_at.desc())
    ).all()
    return list(rows)


def purge_expired(db: Session) -> None:
    db.execute(delete(WebSession).where(WebSession.expires_at <= _now()))


def mark_reauthenticated(row: WebSession) -> None:
    row.reauth_at = _now()


def recently_reauthenticated(row: WebSession) -> bool:
    return row.reauth_at is not None and _now() - row.reauth_at < REAUTH_VALIDITY
