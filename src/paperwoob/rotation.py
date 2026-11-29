"""Master key rotation (ES-02, CT-03).

Procedure for operators:

1. set ``PAPERWOOB_SECRET_KEY=<new key>,<old key>`` and stop the service;
2. run ``rotate-key`` (e.g. ``docker compose run --rm paperwoob rotate-key``);
3. remove the old key from the variable and start the service again.

Everything happens in one transaction: if a single value cannot be decrypted
(for instance because a key is missing from the list), nothing is changed and
the old key must not be thrown away.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import InstrumentedAttribute, Session

from paperwoob import audit
from paperwoob.db.models import Account, AccountSession, Setting, User
from paperwoob.vault import Location, Purpose, Vault


@dataclass(frozen=True, slots=True)
class EncryptedColumn:
    """One column holding vault ciphertexts, and how to compute its location."""

    table: str
    column: InstrumentedAttribute[Any]
    purpose: Purpose
    row_key: Callable[[Any], str]

    def location(self, row: Any) -> Location:
        return Location(self.table, self.column.key, self.row_key(row))


#: Every encrypted column of the schema. A new ``*_enc`` column must be added
#: here, otherwise ``rotate-key`` would leave it behind (a test enforces it).
ENCRYPTED_COLUMNS: Final = (
    EncryptedColumn("accounts", Account.config_enc, Purpose.CREDENTIALS, lambda r: str(r.id)),
    EncryptedColumn(
        "account_sessions",
        AccountSession.storage_enc,
        Purpose.SESSIONS,
        lambda r: str(r.account_id),
    ),
    EncryptedColumn("settings", Setting.value_enc, Purpose.SETTINGS, lambda r: r.key),
    EncryptedColumn("users", User.totp_secret_enc, Purpose.AUTH, lambda r: str(r.id)),
)


def location_of(column: InstrumentedAttribute[Any], row: Any) -> tuple[Purpose, Location]:
    """Return the purpose and location of ``column`` for ``row``."""
    for spec in ENCRYPTED_COLUMNS:
        if spec.column is column:
            return spec.purpose, spec.location(row)
    raise KeyError(f"{column} is not a registered encrypted column")


@dataclass(slots=True)
class RotationReport:
    reencrypted: dict[str, int] = field(default_factory=dict)
    already_current: int = 0

    @property
    def total(self) -> int:
        return sum(self.reencrypted.values())


def stale_ciphertexts(session: Session, vault: Vault) -> int:
    """Number of values still encrypted with a key other than the current one."""
    count = 0
    for spec in ENCRYPTED_COLUMNS:
        for blob in session.scalars(select(spec.column).where(spec.column.is_not(None))):
            if blob is not None and not vault.is_current(blob):
                count += 1
    return count


def rotate(session: Session, vault: Vault, *, actor: str = audit.SYSTEM_ACTOR) -> RotationReport:
    """Re-encrypt every value with the current key. Commits on success only."""
    report = RotationReport()
    model_rows: list[tuple[EncryptedColumn, Any]] = []
    for spec in ENCRYPTED_COLUMNS:
        model = spec.column.class_
        rows = session.scalars(select(model).where(spec.column.is_not(None))).all()
        model_rows.extend((spec, row) for row in rows)

    for spec, row in model_rows:
        blob: bytes = getattr(row, spec.column.key)
        if vault.is_current(blob):
            report.already_current += 1
            continue
        setattr(row, spec.column.key, vault.reencrypt(spec.purpose, spec.location(row), blob))
        name = f"{spec.table}.{spec.column.key}"
        report.reencrypted[name] = report.reencrypted.get(name, 0) + 1

    audit.record(
        session,
        "key.rotated",
        actor=actor,
        details={
            "key_id": vault.current_key_id,
            "reencrypted": report.reencrypted,
            "already_current": report.already_current,
        },
    )
    session.commit()
    return report
