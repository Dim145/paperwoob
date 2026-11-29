from __future__ import annotations

import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import DatabaseError, IntegrityError, StatementError
from sqlalchemy.orm import Session

from paperwoob.config import Settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import MigrationError, current_revision, head_revision, upgrade_to_head
from paperwoob.db.models import (
    Account,
    AuditLog,
    Base,
    Document,
    Subscription,
)
from paperwoob.enums import AccountStatus, DocumentStatus

EXPECTED_TABLES = {
    "users",
    "web_sessions",
    "api_tokens",
    "settings",
    "accounts",
    "account_sessions",
    "subscriptions",
    "documents",
    "runs",
    "pending_interactions",
    "type_mappings",
    "custom_field_mappings",
    "repositories",
    "modules",
    "module_events",
    "audit_log",
}


def test_migration_creates_every_table(engine: Engine) -> None:
    tables = set(inspect(engine).get_table_names())
    assert tables >= EXPECTED_TABLES
    assert current_revision(engine) == head_revision()


def test_migration_matches_models(engine: Engine) -> None:
    """The ORM metadata and the migrated schema must not drift."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    with engine.connect() as connection:
        diff = compare_metadata(MigrationContext.configure(connection), Base.metadata)
    assert diff == []


def test_upgrade_is_idempotent(engine: Engine) -> None:
    assert upgrade_to_head(engine) == head_revision()


def test_newer_database_is_refused(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text("UPDATE alembic_version SET version_num = 'ffff_future'"))
    with pytest.raises(MigrationError, match="newer paperwoob version"):
        upgrade_to_head(engine)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_database_file_is_private(settings: Settings, engine: Engine) -> None:
    mode = stat.S_IMODE(settings.database_path.stat().st_mode)
    assert mode == 0o600


def test_pragmas(engine: Engine) -> None:
    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert connection.execute(text("PRAGMA journal_mode")).scalar() == "wal"
        assert connection.execute(text("PRAGMA secure_delete")).scalar() == 1


def _account(session: Session, name: str = "Phone") -> Account:
    account = Account(name=name, module="fake")
    session.add(account)
    session.flush()
    return account


def test_document_uniqueness(engine: Engine) -> None:
    with Session(engine) as session:
        account = _account(session)
        sub = Subscription(account_id=account.id, remote_id="line-1", label="Line")
        session.add(sub)
        session.flush()
        for _ in range(2):
            session.add(
                Document(
                    account_id=account.id,
                    subscription_id=sub.id,
                    remote_id="inv-1",
                    label="Invoice",
                    status=DocumentStatus.DISCOVERED,
                )
            )
        with pytest.raises(IntegrityError):
            session.flush()


def test_account_deletion_keeps_reduced_history(engine: Engine) -> None:
    with Session(engine) as session:
        account = _account(session)
        sub = Subscription(account_id=account.id, remote_id="line-1", label="Line")
        session.add(sub)
        session.flush()
        session.add(
            Document(
                account_id=account.id,
                subscription_id=sub.id,
                remote_id="inv-1",
                label="Invoice",
                status=DocumentStatus.IMPORTED,
            )
        )
        session.commit()
        session.execute(text("DELETE FROM accounts WHERE id = :id"), {"id": account.id})
        session.commit()
        document = session.query(Document).one()
        assert document.account_id is None
        assert document.subscription_id is None
        assert session.query(Subscription).count() == 0


def test_enum_values_are_validated(engine: Engine) -> None:
    with Session(engine) as session:
        account = _account(session)
        assert account.status is AccountStatus.NEW
        session.execute(text("UPDATE accounts SET status = 'bogus'"))
        session.commit()
        session.expire_all()
        with pytest.raises(LookupError):
            session.query(Account).one()


def test_naive_datetimes_are_refused(engine: Engine) -> None:
    with Session(engine) as session:
        session.add(AuditLog(actor="system", event="test", created_at=datetime(2026, 1, 1)))
        with pytest.raises(StatementError, match="naive datetimes"):
            session.flush()


def test_datetimes_come_back_as_utc(engine: Engine) -> None:
    with Session(engine) as session:
        session.add(AuditLog(actor="system", event="test"))
        session.commit()
        entry = session.query(AuditLog).one()
        assert entry.created_at.tzinfo is UTC


# --------------------------------------------------------------------------- audit log (ES-30)


def test_audit_log_cannot_be_updated(engine: Engine) -> None:
    with Session(engine) as session:
        session.add(AuditLog(actor="admin", event="login.success"))
        session.commit()
    with engine.begin() as connection, pytest.raises(DatabaseError, match="append-only"):
        connection.execute(text("UPDATE audit_log SET actor = 'mallory'"))


def test_recent_audit_rows_cannot_be_deleted(engine: Engine) -> None:
    with Session(engine) as session:
        session.add(AuditLog(actor="admin", event="login.success"))
        session.commit()
    with engine.begin() as connection, pytest.raises(DatabaseError, match="younger than 30"):
        connection.execute(text("DELETE FROM audit_log"))


def test_old_audit_rows_can_be_purged(engine: Engine) -> None:
    old = datetime.now(UTC) - timedelta(days=400)
    with Session(engine) as session:
        session.add(AuditLog(actor="admin", event="login.success", created_at=old))
        session.add(AuditLog(actor="admin", event="login.success"))
        session.commit()
    with engine.begin() as connection:
        cutoff = (datetime.now(UTC) - timedelta(days=365)).strftime("%Y-%m-%d %H:%M:%S")
        result = connection.execute(
            text("DELETE FROM audit_log WHERE created_at < :cutoff"), {"cutoff": cutoff}
        )
        assert result.rowcount == 1


def test_existing_database_file_permissions_untouched(tmp_path: Path) -> None:
    path = tmp_path / "existing.db"
    path.write_bytes(b"")
    path.chmod(0o600)
    engine = create_db_engine(path)
    engine.dispose()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_loose_database_permissions_are_tightened(tmp_path: Path) -> None:
    path = tmp_path / "restored.db"
    path.write_bytes(b"")
    path.chmod(0o644)
    wal = tmp_path / "restored.db-wal"
    wal.write_bytes(b"")
    wal.chmod(0o664)
    create_db_engine(path).dispose()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(wal.stat().st_mode) == 0o600
