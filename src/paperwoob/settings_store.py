"""Settings stored in the database, and global alerts (spec 6.1, EF-65, section 10).

A value provided by the environment always wins over the stored one, and the
interface shows it locked. Secret values are encrypted with the vault
(``settings.value_enc``, purpose SETTINGS).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.db.models import Setting
from paperwoob.vault import Location, Purpose, Vault

# Keys (namespaced).
PAPERLESS_URL: Final = "paperless.url"
PAPERLESS_PUBLIC_URL: Final = "paperless.public_url"
# Setting name of the (encrypted) Paperless token, not a token.
PAPERLESS_TOKEN: Final = "paperless.token"  # noqa: S105  # nosec B105
SYSTEM_TAG: Final = "classification.system_tag"
YEAR_TAG: Final = "classification.year_tag"
ALERT_PREFIX: Final = "alert."

DEFAULT_SYSTEM_TAG: Final = "paperwoob"


def _location(key: str) -> Location:
    return Location("settings", "value_enc", key)


def get(session: Session, key: str) -> str | None:
    row = session.get(Setting, key)
    return None if row is None else row.value


def set_value(
    session: Session, key: str, value: str | None, *, actor: str = audit.SYSTEM_ACTOR
) -> None:
    row = session.get(Setting, key)
    if value is None:
        if row is not None:
            session.delete(row)
    elif row is None:
        session.add(Setting(key=key, value=value))
    else:
        row.value = value
        row.value_enc = None
    if not key.startswith(ALERT_PREFIX):
        audit.record(session, "settings.changed", actor=actor, target=key)


def set_internal(session: Session, key: str, value: str) -> None:
    """Bookkeeping value written by paperwoob itself (not audited)."""
    row = session.get(Setting, key)
    if row is None:
        session.add(Setting(key=key, value=value))
    else:
        row.value = value
        row.value_enc = None


def get_secret(session: Session, vault: Vault, key: str) -> str | None:
    row = session.get(Setting, key)
    if row is None or row.value_enc is None:
        return None
    return vault.decrypt(Purpose.SETTINGS, _location(key), row.value_enc).decode("utf-8")


def set_secret(
    session: Session, vault: Vault, key: str, value: str | None, *, actor: str = audit.SYSTEM_ACTOR
) -> None:
    row = session.get(Setting, key)
    if value is None:
        if row is not None:
            session.delete(row)
    else:
        blob = vault.encrypt(Purpose.SETTINGS, _location(key), value.encode("utf-8"))
        if row is None:
            session.add(Setting(key=key, value_enc=blob))
        else:
            row.value = None
            row.value_enc = blob
    # Only the fact that it changed is audited, never the value (ES-30).
    audit.record(session, "settings.secret_changed", actor=actor, target=key)


def system_tag(session: Session) -> str | None:
    """EF-25: the tag added to every imported document ('' disables it)."""
    value = get(session, SYSTEM_TAG)
    return DEFAULT_SYSTEM_TAG if value is None else (value or None)


def year_tag(session: Session) -> bool:
    return get(session, YEAR_TAG) == "true"


# --------------------------------------------------------------------------- alerts


def raise_alert(session: Session, name: str, kind: str, message: str) -> None:
    payload = {"kind": kind, "message": message[:500], "at": datetime.now(UTC).isoformat()}
    set_value(session, ALERT_PREFIX + name, json.dumps(payload))


def clear_alert(session: Session, name: str) -> None:
    set_value(session, ALERT_PREFIX + name, None)


def get_alert(session: Session, name: str) -> dict[str, Any] | None:
    raw = get(session, ALERT_PREFIX + name)
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return {"kind": "unknown", "message": ""}
    return value if isinstance(value, dict) else None
