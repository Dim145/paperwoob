from __future__ import annotations

from collections.abc import Iterator
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from paperwoob.accounts import SECRET_MODE_ASK, AccountService
from paperwoob.config import Settings
from paperwoob.db.models import Account, Document, Run
from paperwoob.enums import AccountStatus, DocumentStatus, ErrorKind, InitialImportMode, RunStatus
from paperwoob.module_paths import UnsignedModulesRefused
from paperwoob.sync.engine import SyncBusy, SyncEngine, SyncRefused, status_after_error
from paperwoob.sync.sinks import LocalDirectorySink, safe_component
from paperwoob.vault import Vault


@pytest.fixture
def vault(unsigned_settings: Settings) -> Vault:
    return Vault(unsigned_settings.secret_keys)


@pytest.fixture
def db(unsigned_settings: Settings) -> Iterator[Engine]:
    from paperwoob.db.engine import create_db_engine
    from paperwoob.db.migrate import upgrade_to_head

    engine = create_db_engine(unsigned_settings.database_path)
    upgrade_to_head(engine)
    yield engine
    engine.dispose()


def _account(db: Engine, vault: Vault, login: str, name: str = "Phone", **params: str) -> None:
    with Session(db) as session:
        AccountService(session, vault).create(
            name,
            "paperwoob_fake",
            {
                "login": login,
                "password": f"pw-{login}",
                "subscriptions": "2",
                "documents": "3",
                **params,
            },
        )
        session.commit()


def _engine(
    settings: Settings, db: Engine, vault: Vault, out: Path, fake_modules: Path
) -> SyncEngine:
    return SyncEngine(
        settings, db, vault, LocalDirectorySink(out), extra_module_dirs=[fake_modules]
    )


def _account_row(db: Engine, name: str = "Phone") -> Account:
    with Session(db) as session:
        return session.scalars(select(Account).where(Account.name == name)).one()


def test_sync_then_nothing_new(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    engine = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules)
    report = engine.sync("Phone")
    assert report.status is RunStatus.SUCCEEDED
    assert report.counters["imported"] == 6
    files = sorted(p.relative_to(tmp_path / "out") for p in (tmp_path / "out").rglob("*.pdf"))
    assert len(files) == 6 and str(files[0]).startswith("Phone/Line 0/")
    with Session(db) as session:
        assert {d.status for d in session.scalars(select(Document))} == {DocumentStatus.IMPORTED}
        assert all(d.sha256 and len(d.sha256) == 64 for d in session.scalars(select(Document)))
        run = session.get(Run, report.run_id)
        assert run is not None and run.status is RunStatus.SUCCEEDED
    account = _account_row(db)
    assert account.status is AccountStatus.OK and account.last_run_at is not None

    second = engine.sync("Phone")
    assert second.counters["imported"] == 0 and second.counters["known"] == 6
    assert len(list((tmp_path / "out").rglob("*.pdf"))) == 6


def test_transit_files_are_removed(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    from dataclasses import replace

    _account(db, vault, fake_login)
    engine = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules)
    tmp_root = tmp_path / "tmp"
    tmp_root.mkdir()
    engine.options = replace(engine.options, tmp_root=tmp_root)
    engine.sync("Phone")
    assert list(tmp_root.iterdir()) == []


def test_dry_run_downloads_nothing(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync(
        "Phone", dry_run=True
    )
    assert len(report.planned) == 6
    assert not (tmp_path / "out").exists() or not list((tmp_path / "out").rglob("*.pdf"))


def test_invalid_credentials_status(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    with Session(db) as session:
        AccountService(session, vault).create(
            "Phone", "paperwoob_fake", {"login": fake_login, "password": "bad"}
        )
        session.commit()
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    assert report.status is RunStatus.FAILED
    assert report.error is not None and report.error.kind is ErrorKind.INVALID_CREDENTIALS
    account = _account_row(db)
    assert account.status is AccountStatus.INVALID_CREDENTIALS
    assert account.consecutive_failures == 1


def test_2fa_needed_in_scheduled_run(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login, scenario="otp")
    _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    assert _account_row(db).status is AccountStatus.LOGIN_REQUIRED


def test_documents_without_file(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login, scenario="no_file", subscriptions="1", documents="4")
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    assert report.counters["unavailable"] == 2 and report.counters["imported"] == 2


@pytest.mark.parametrize(
    ("mode", "since", "imported"),
    [
        (InitialImportMode.NEW_ONLY, None, 0),
        (InitialImportMode.SINCE, date(2025, 11, 1), 4),
        (InitialImportMode.ALL, None, 6),
    ],
)
def test_initial_import_modes(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
    mode: InitialImportMode,
    since: date | None,
    imported: int,
) -> None:
    _account(db, vault, fake_login)
    with Session(db) as session:
        session.execute(
            update(Account).values(initial_import_mode=mode, initial_import_since=since)
        )
        session.commit()
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    assert report.counters["imported"] == imported


def test_document_type_selection(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    with Session(db) as session:
        session.execute(update(Account).values(doc_types=["bill"]))
        session.commit()
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    assert report.counters["imported"] == 2
    with Session(db) as session:
        assert {d.doc_type for d in session.scalars(select(Document))} == {"bill"}


def test_concurrent_sync_is_refused(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    with Session(db) as session:
        session.execute(update(Account).values(status=AccountStatus.SYNCING))
        session.commit()
    with pytest.raises(SyncBusy):
        _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")


def test_ask_mode_requires_manual_secret(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    with Session(db) as session:
        AccountService(session, vault).create(
            "Phone",
            "paperwoob_fake",
            {"login": fake_login, "password": f"pw-{fake_login}"},
            {"password": SECRET_MODE_ASK},
        )
        session.commit()
    engine = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules)
    with pytest.raises(SyncRefused, match="manual"):
        engine.sync("Phone")
    report = engine.sync("Phone", asked_secrets={"password": f"pw-{fake_login}"})
    assert report.status is RunStatus.SUCCEEDED


def test_unsigned_modules_need_the_flag(
    settings: Settings, db: Engine, fake_modules: Path, tmp_path: Path
) -> None:
    with pytest.raises(UnsignedModulesRefused):
        SyncEngine(
            settings,
            db,
            Vault(settings.secret_keys),
            LocalDirectorySink(tmp_path),
            extra_module_dirs=[fake_modules],
        )


def test_run_log_is_masked(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login, scenario="crash")
    report = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    with Session(db) as session:
        run = session.get(Run, report.run_id)
        assert run is not None and run.log is not None
        assert f"pw-{fake_login}" not in run.log
    assert _account_row(db).status is AccountStatus.MODULE_ERROR


@pytest.mark.parametrize(
    ("kind", "previous", "consecutive", "expected"),
    [
        (ErrorKind.INVALID_CREDENTIALS, AccountStatus.OK, 1, AccountStatus.INVALID_CREDENTIALS),
        (ErrorKind.CAPTCHA, AccountStatus.OK, 1, AccountStatus.ACTION_NEEDED),
        (ErrorKind.INTERACTION_REQUIRED, AccountStatus.OK, 1, AccountStatus.LOGIN_REQUIRED),
        (ErrorKind.SITE_UNAVAILABLE, AccountStatus.OK, 5, AccountStatus.OK),
        (ErrorKind.SITE_UNAVAILABLE, AccountStatus.NEW, 1, AccountStatus.NEW),
        (ErrorKind.WORKER_FAILURE, AccountStatus.OK, 2, AccountStatus.OK),
        (ErrorKind.WORKER_FAILURE, AccountStatus.OK, 3, AccountStatus.MODULE_ERROR),
        (ErrorKind.CONFIG_REVIEW, AccountStatus.OK, 1, AccountStatus.CONFIG_REVIEW),
    ],
)
def test_status_after_error(
    kind: ErrorKind, previous: AccountStatus, consecutive: int, expected: AccountStatus
) -> None:
    assert status_after_error(kind, previous, consecutive) is expected


# --------------------------------------------------------------------------- local sink


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("../../etc/passwd", "etc_passwd"),
        ("..", "fallback"),
        ("", "fallback"),
        ("Facture\x1b[31m rouge", "Facture_31m rouge"),
        ("a/b\\c", "a_b_c"),
        (".hidden", "hidden"),
    ],
)
def test_safe_component(text: str, expected: str) -> None:
    assert safe_component(text, "fallback") == expected


def test_dry_run_records_nothing(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    with Session(db) as session:
        session.execute(update(Account).values(initial_import_mode=InitialImportMode.NEW_ONLY))
        session.commit()
    engine = _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules)
    engine.sync("Phone", dry_run=True)
    with Session(db) as session:
        assert session.scalars(select(Document)).all() == []
    assert _account_row(db).last_run_at is None
    # The first real run still applies the initial import mode.
    assert engine.sync("Phone").counters["imported"] == 0


def test_deleting_with_history_keeps_only_label_and_date(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    fake_modules: Path,
    fake_login: str,
    tmp_path: Path,
) -> None:
    _account(db, vault, fake_login)
    _engine(unsigned_settings, db, vault, tmp_path / "out", fake_modules).sync("Phone")
    with Session(db) as session:
        service = AccountService(session, vault)
        service.delete(service.get("Phone"), keep_history=True)
        session.commit()
        docs = session.scalars(select(Document)).all()
        assert len(docs) == 6
        for doc in docs:
            assert doc.label and doc.doc_date
            assert doc.account_id is None and doc.remote_id is None and doc.sha256 is None
            assert doc.doc_type is None and doc.format is None
        assert session.scalars(select(Run)).all() == []
