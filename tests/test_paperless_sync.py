"""Synchronisation into a (simulated) Paperless-ngx, with the fake woob module."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from fake_paperless import BASE, TOKEN, FakePaperless
from paperwoob import settings_store
from paperwoob.accounts import AccountService
from paperwoob.config import Settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import upgrade_to_head
from paperwoob.db.models import Account, CustomFieldMapping, Document, TypeMapping
from paperwoob.enums import DocumentStatus, ErrorKind, RunStatus
from paperwoob.paperless.client import PaperlessClient, Target
from paperwoob.sensitive import Secret
from paperwoob.sync.engine import PAPERLESS_ALERT, SyncEngine, SyncRefused
from paperwoob.sync.paperless_sink import PaperlessSink
from paperwoob.vault import Vault


@pytest.fixture
def fake() -> Iterator[FakePaperless]:
    paperless = FakePaperless()
    with respx.mock(assert_all_called=False) as router:
        paperless.install(router)
        yield paperless


@pytest.fixture
def db(unsigned_settings: Settings) -> Iterator[Engine]:
    engine = create_db_engine(unsigned_settings.database_path)
    upgrade_to_head(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def vault(unsigned_settings: Settings) -> Vault:
    return Vault(unsigned_settings.secret_keys)


@pytest.fixture
def client(fake: FakePaperless) -> Iterator[PaperlessClient]:
    with PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c:
        yield c


def _setup(db: Engine, vault: Vault, login: str, name: str = "Phone", **params: str) -> None:
    with Session(db) as session:
        account = AccountService(session, vault).create(
            name,
            "paperwoob_fake",
            {"login": login, "password": f"pw-{login}", "documents": "3", **params},
        )
        account.mapping = {"correspondent": 1, "tags": [1]}
        session.merge(TypeMapping(woob_type="bill", paperless_document_type_id=1))
        session.merge(TypeMapping(woob_type="payslip", paperless_document_type_id=2))
        if not session.scalars(select(CustomFieldMapping)).first():
            for source, field_id in (("total_price", 1), ("due_date", 2), ("source_id", 3)):
                session.add(
                    CustomFieldMapping(source_field=source, paperless_custom_field_id=field_id)
                )
        session.commit()


def _engine(
    settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    modules: Path,
    **sink: float,
) -> SyncEngine:
    paperless = PaperlessSink(
        client,
        poll_timeout=sink.get("poll_timeout", 5.0),
        poll_interval=0,
        sleep=lambda _s: None,
    )
    return SyncEngine(settings, db, vault, paperless, extra_module_dirs=[modules])


def _documents(db: Engine) -> list[Document]:
    with Session(db) as session:
        return list(session.scalars(select(Document).order_by(Document.id)))


def test_import_with_full_classification(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    engine = _engine(unsigned_settings, db, vault, client, fake_modules)
    report = engine.sync("Phone")
    assert report.status is RunStatus.SUCCEEDED, report.error
    assert report.counters["uploaded"] == 3 and report.counters["imported"] == 3

    # EF-25: the system tag was created (without auto-matching) and added everywhere.
    assert ("tags", {"name": "paperwoob", "matching_algorithm": 0}) in fake.created_objects
    system_tag = next(i for i, n in fake.tags.items() if n == "paperwoob")
    bill = fake.uploads[0].fields
    assert bill["title"] == ["Phone – Document 2025-12"]
    assert bill["created"] == ["2025-12-01"]
    assert bill["correspondent"] == ["1"]
    assert bill["document_type"] == ["1"]  # from the global type table (EF-20)
    assert bill["tags"] == ["1", str(system_tag)]
    fields = json.loads(bill["custom_fields"][0])
    assert fields == {
        "1": "EUR42.50",
        "2": "2025-12-15",
        "3": "paperwoob_fake:1:line-0:line-0-doc-0",
    }
    payslip = fake.uploads[1].fields
    assert payslip["document_type"] == ["2"]
    assert json.loads(payslip["custom_fields"][0]) == {"3": "paperwoob_fake:1:line-0:line-0-doc-1"}

    docs = _documents(db)
    assert {d.status for d in docs} == {DocumentStatus.IMPORTED}
    assert sorted(d.paperless_document_id or 0 for d in docs) == [101, 102, 103]
    # ES-40: amounts are never stored.
    with Session(db) as session:
        assert "42.50" not in str([vars(d) for d in session.scalars(select(Document))])

    second = engine.sync("Phone")
    assert second.counters["uploaded"] == 0 and len(fake.uploads) == 3


def test_content_already_in_paperless(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login, name="First")
    _setup(db, vault, fake_login, name="Same content")
    engine = _engine(unsigned_settings, db, vault, client, fake_modules)
    engine.sync("First")
    report = engine.sync("Same content")
    assert report.counters["duplicates"] == 3 and report.counters["uploaded"] == 0
    assert len(fake.uploads) == 3


def test_duplicate_rejected_by_paperless(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    fake.permissions.remove("view_document")  # no pre-check possible
    fake.duplicate_policy = True
    _setup(db, vault, fake_login, name="First")
    _setup(db, vault, fake_login, name="Same content")
    engine = _engine(unsigned_settings, db, vault, client, fake_modules)
    engine.sync("First")
    report = engine.sync("Same content")
    assert report.counters["duplicates"] == 3
    statuses = [d.status for d in _documents(db)]
    assert statuses.count(DocumentStatus.IMPORTED_DUPLICATE) == 3


def test_paperless_down_then_back(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    """Criterion 10: no document is lost when Paperless stops during a sync."""
    _setup(db, vault, fake_login)
    fake.fail_after = 1
    engine = _engine(unsigned_settings, db, vault, client, fake_modules)
    report = engine.sync("Phone")
    assert report.status is RunStatus.FAILED
    assert report.error is not None and report.error.kind is ErrorKind.PAPERLESS_UNREACHABLE
    with Session(db) as session:
        assert settings_store.get_alert(session, PAPERLESS_ALERT)["kind"] == "paperless_unreachable"
        failed = session.scalars(
            select(Document).where(Document.status == DocumentStatus.FAILED_TRANSIENT)
        ).all()
        assert len(failed) == 1 and failed[0].attempts == 0  # not the document's fault

    fake.down, fake.fail_after = False, None
    report = engine.sync("Phone")
    assert report.status is RunStatus.SUCCEEDED
    assert {d.status for d in _documents(db)} == {DocumentStatus.IMPORTED}
    with Session(db) as session:
        assert settings_store.get_alert(session, PAPERLESS_ALERT) is None


def test_unreachable_paperless_does_not_touch_the_site(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    fake.down = True
    report = _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone")
    assert report.status is RunStatus.FAILED
    assert report.sandbox == {}  # no worker was started
    assert _documents(db) == []


def test_rejected_token_suspends_synchronisations(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    fake.reject_token = True
    engine = _engine(unsigned_settings, db, vault, client, fake_modules)
    report = engine.sync("Phone")
    assert report.error is not None and report.error.kind is ErrorKind.PAPERLESS_AUTH
    with pytest.raises(SyncRefused, match="suspended"):
        engine.sync("Phone")
    fake.reject_token = False
    with Session(db) as session:
        settings_store.clear_alert(session, PAPERLESS_ALERT)
        session.commit()
    assert engine.sync("Phone").status is RunStatus.SUCCEEDED


def test_unsupported_format_is_permanent(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login, scenario="html_document")
    report = _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone")
    assert report.status is RunStatus.PARTIAL
    docs = _documents(db)
    assert {d.status for d in docs} == {DocumentStatus.FAILED_PERMANENT}
    assert {d.error_kind for d in docs} == {ErrorKind.UNSUPPORTED_FORMAT}
    assert all("not supported" in (d.error_message or "") for d in docs)


def test_slow_consumption_is_followed_later(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    fake.task_delay = 10_000
    engine = _engine(unsigned_settings, db, vault, client, fake_modules, poll_timeout=0)
    report = engine.sync("Phone")
    assert report.counters["pending"] == 3
    assert {d.status for d in _documents(db)} == {DocumentStatus.UPLOADED}
    fake.task_delay = 0
    report = engine.sync("Phone")
    assert report.counters["imported"] == 3
    assert len(fake.uploads) == 3  # nothing uploaded twice


def test_dry_run_shows_titles(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    with Session(db) as session:
        session.execute(update(Account).values(mapping={"title": "{date:%Y-%m} {account}"}))
        session.commit()
    report = _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone", dry_run=True)
    assert [p.details["title"] for p in report.planned] == [
        "2025-12 Phone",
        "2025-11 Phone",
        "2025-10 Phone",
    ]
    assert fake.uploads == []


def test_year_tag(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    with Session(db) as session:
        settings_store.set_value(session, settings_store.YEAR_TAG, "true")
        settings_store.set_value(session, settings_store.SYSTEM_TAG, "")
        session.commit()
    _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone")
    year = next(i for i, n in fake.tags.items() if n == "2025")
    assert fake.uploads[0].fields["tags"] == ["1", str(year)]
    assert "paperwoob" not in fake.tags.values()


def test_missing_tag_permission_is_a_warning(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    fake.permissions.remove("add_tag")
    _setup(db, vault, fake_login)
    report = _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone")
    assert report.status is RunStatus.SUCCEEDED
    assert fake.uploads[0].fields["tags"] == ["1"]


def test_dry_run_creates_nothing_in_paperless(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    with Session(db) as session:
        settings_store.set_value(session, settings_store.YEAR_TAG, "true")
        session.commit()
    _engine(unsigned_settings, db, vault, client, fake_modules).sync("Phone", dry_run=True)
    assert fake.created_objects == [] and fake.uploads == []


def test_polling_backs_off(
    unsigned_settings: Settings,
    db: Engine,
    vault: Vault,
    client: PaperlessClient,
    fake: FakePaperless,
    fake_modules: Path,
    fake_login: str,
) -> None:
    _setup(db, vault, fake_login)
    fake.task_delay = 4
    sleeps: list[float] = []
    sink = PaperlessSink(
        client, poll_timeout=60, poll_interval=2, max_poll_interval=5, sleep=sleeps.append
    )
    engine = SyncEngine(unsigned_settings, db, vault, sink, extra_module_dirs=[fake_modules])
    assert engine.sync("Phone").counters["imported"] == 3
    assert sleeps[:4] == [2, 3.0, 4.5, 5]
