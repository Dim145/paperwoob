"""J5 step 3: interactive login (EF-51 to EF-54)."""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from conftest import FAKE_MODULES
from paperwoob.accounts import AccountService
from paperwoob.config import Settings
from paperwoob.db.models import Account, PendingInteraction
from paperwoob.enums import AccountStatus, ErrorKind, InteractionKind, RunStatus
from paperwoob.interactions import CANCELLED_MESSAGE, EXPIRED_MESSAGE, InteractionBroker
from paperwoob.providers.base import ConfigField, FieldKind, ProviderError, Question
from paperwoob.sync.engine import SyncEngine
from paperwoob.sync.sinks import LocalDirectorySink
from paperwoob.vault import Vault
from paperwoob.worker.client import Cancel, WorkerOptions, WorkerSession

sys.path.insert(0, str(FAKE_MODULES))
from paperwoob_fake.module import expected_otp


@pytest.fixture
def db(unsigned_settings: Settings) -> Iterator[Engine]:
    from paperwoob.db.engine import create_db_engine
    from paperwoob.db.migrate import upgrade_to_head

    engine = create_db_engine(unsigned_settings.database_path)
    upgrade_to_head(engine)
    yield engine
    engine.dispose()


def _account_id(db: Engine, settings: Settings, login: str, **params: str) -> int:
    with Session(db) as session:
        account = AccountService(session, Vault(settings.secret_keys)).create(
            "Phone",
            "paperwoob_fake",
            {"login": login, "password": f"pw-{login}", "documents": "1", **params},
        )
        session.commit()
        return account.id


CODE = Question(
    kind=InteractionKind.FIELDS,
    prompt="Code sent to 06 •• •• •• 42",
    fields=[ConfigField(key="otp", label="Code", kind=FieldKind.TEXT, required=True)],
)


def _in_thread(action: Callable[[], Any]) -> tuple[threading.Thread, list[Any]]:
    result: list[Any] = []

    def run() -> None:
        try:
            result.append(action())
        except Exception as exc:  # noqa: BLE001 - handed to the test
            result.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    return thread, result


def _wait_pending(broker: InteractionBroker, db: Engine, account_id: int) -> PendingInteraction:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        with Session(db) as session:
            row = broker.pending(session, account_id)
            if row is not None:
                return row
        time.sleep(0.05)
    raise AssertionError("no question")


# ---------------------------------------------------------- broker


def test_answers_reach_the_run_and_are_never_stored(
    db: Engine, unsigned_settings: Settings, fake_login: str
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login)
    broker = InteractionBroker(db)
    thread, result = _in_thread(lambda: broker.handler(account_id)(CODE))
    row = _wait_pending(broker, db, account_id)
    assert row.kind is InteractionKind.FIELDS and row.prompt == CODE.prompt
    assert row.fields[0]["key"] == "otp"
    assert broker.waiting(account_id)
    assert not broker.answer(account_id + 1, row.id, {"otp": "1"})  # another account
    assert broker.answer(account_id, row.id, {"otp": "123456", "extra": "dropped"})
    assert not broker.answer(account_id, row.id, {"otp": "654321"})  # answered once
    thread.join(5)
    assert result == [{"otp": "123456"}]
    with Session(db) as session:
        assert session.scalar(select(func.count()).select_from(PendingInteraction)) == 0
        assert broker.pending(session, account_id) is None


def test_questions_expire_or_are_cancelled(
    db: Engine, unsigned_settings: Settings, fake_login: str
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login)
    broker = InteractionBroker(db, timeout=timedelta(milliseconds=200))
    with pytest.raises(ProviderError, match="10 minutes") as expired:
        broker.handler(account_id)(CODE)
    assert expired.value.kind is ErrorKind.INTERACTION_REQUIRED

    broker = InteractionBroker(db)
    thread, result = _in_thread(lambda: broker.handler(account_id)(CODE))
    row = _wait_pending(broker, db, account_id)
    assert broker.cancel(account_id, row.id)
    thread.join(5)
    assert isinstance(result[0], ProviderError) and str(result[0]) == CANCELLED_MESSAGE


def test_stale_questions_are_dropped_at_start(
    db: Engine, unsigned_settings: Settings, fake_login: str
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login)
    with Session(db) as session:
        session.add(
            PendingInteraction(
                account_id=account_id,
                kind=InteractionKind.FIELDS,
                prompt="left over",
                expires_at=datetime.now(UTC),
            )
        )
        session.commit()
    broker = InteractionBroker(db)
    broker.clear_stale()
    with Session(db) as session:
        assert session.scalar(select(func.count()).select_from(PendingInteraction)) == 0


def test_waiting_for_a_human_pauses_the_worker_time_limit() -> None:
    def slow(_question: Question) -> dict[str, str]:
        time.sleep(1.2)
        return {"otp": "1"}

    session = WorkerSession(
        WorkerOptions(timeout=timedelta(seconds=30), memory_limit=384 * 1024**2, sandbox="auto"),
        modules_dir=None,
        label="test",
        interaction_handler=slow,
    )
    session._arm(1.0)
    try:
        reply = session._answer(CODE)
        assert not isinstance(reply, Cancel)
        assert not session._expired.is_set()
        assert session._deadline - time.monotonic() > 100
    finally:
        assert session._timer is not None
        session._timer.cancel()


# ---------------------------------------------------------- with the fake module


def _sync(
    settings: Settings, db: Engine, out: Path, broker: InteractionBroker, account_id: int
) -> Any:
    engine = SyncEngine(
        settings,
        db,
        Vault(settings.secret_keys),
        LocalDirectorySink(out),
        extra_module_dirs=[FAKE_MODULES],
    )
    return engine.sync("Phone", interaction_handler=broker.handler(account_id))


def _status(db: Engine, account_id: int) -> tuple[AccountStatus, str | None]:
    with Session(db) as session:
        account = session.get(Account, account_id)
        assert account is not None
        return account.status, account.status_message


def test_code_login_then_scheduled_runs_reuse_the_session(
    db: Engine, unsigned_settings: Settings, fake_login: str, tmp_path: Path
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login, scenario="otp")
    broker = InteractionBroker(db)
    thread, result = _in_thread(
        lambda: _sync(unsigned_settings, db, tmp_path / "out", broker, account_id)
    )
    row = _wait_pending(broker, db, account_id)
    assert row.fields[0]["label"] == "Code received by SMS"
    assert broker.answer(account_id, row.id, {"otp": expected_otp(fake_login)})
    thread.join(120)
    assert result[0].status is RunStatus.SUCCEEDED
    assert _status(db, account_id)[0] is AccountStatus.OK

    # EF-53: the next (non-interactive) run reuses the stored session.
    engine = SyncEngine(
        unsigned_settings,
        db,
        Vault(unsigned_settings.secret_keys),
        LocalDirectorySink(tmp_path / "out"),
        extra_module_dirs=[FAKE_MODULES],
    )
    assert engine.sync("Phone").status is RunStatus.SUCCEEDED


def test_wrong_code_means_login_required(
    db: Engine, unsigned_settings: Settings, fake_login: str, tmp_path: Path
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login, scenario="otp")
    broker = InteractionBroker(db)
    thread, result = _in_thread(
        lambda: _sync(unsigned_settings, db, tmp_path / "out", broker, account_id)
    )
    row = _wait_pending(broker, db, account_id)
    broker.answer(account_id, row.id, {"otp": "000000"})
    thread.join(120)
    assert result[0].status is RunStatus.FAILED
    status, message = _status(db, account_id)
    assert status is AccountStatus.LOGIN_REQUIRED
    assert message == "The website refused the answer to its question."


def test_app_validation_and_expiry(
    db: Engine, unsigned_settings: Settings, fake_login: str, tmp_path: Path
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login, scenario="app_validation")
    broker = InteractionBroker(db)
    thread, result = _in_thread(
        lambda: _sync(unsigned_settings, db, tmp_path / "out", broker, account_id)
    )
    row = _wait_pending(broker, db, account_id)
    assert row.kind is InteractionKind.APP_VALIDATION
    assert "mobile application" in row.prompt and row.fields == []
    broker.answer(account_id, row.id, {})
    thread.join(120)
    assert result[0].status is RunStatus.SUCCEEDED

    # EF-52: nobody answers; the account needs a login again.
    with Session(db) as session:
        session.query(Account).delete()
        session.commit()
    account_id = _account_id(db, unsigned_settings, fake_login + "x", scenario="app_validation")
    quick = InteractionBroker(db, timeout=timedelta(milliseconds=300))
    report = _sync(unsigned_settings, db, tmp_path / "out", quick, account_id)
    assert report.status is RunStatus.FAILED
    assert _status(db, account_id) == (AccountStatus.LOGIN_REQUIRED, EXPIRED_MESSAGE)


def test_captcha_is_explained(
    db: Engine, unsigned_settings: Settings, fake_login: str, tmp_path: Path
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login, scenario="captcha")
    report = _sync(unsigned_settings, db, tmp_path / "out", InteractionBroker(db), account_id)
    assert report.status is RunStatus.FAILED
    status, message = _status(db, account_id)
    assert status is AccountStatus.ACTION_NEEDED  # EF-54
    assert message is not None and "CAPTCHA" in message


def test_shutdown_ends_the_waiting_runs(
    db: Engine, unsigned_settings: Settings, fake_login: str
) -> None:
    account_id = _account_id(db, unsigned_settings, fake_login)
    broker = InteractionBroker(db)
    thread, result = _in_thread(lambda: broker.handler(account_id)(CODE))
    _wait_pending(broker, db, account_id)
    assert broker.cancel_all() == 1
    thread.join(5)
    assert isinstance(result[0], ProviderError) and str(result[0]) == CANCELLED_MESSAGE


def test_shutdown_stops_following_paperless_tasks(
    db: Engine, unsigned_settings: Settings, fake_login: str
) -> None:
    from types import SimpleNamespace

    from paperwoob.db.models import Document
    from paperwoob.enums import DocumentStatus
    from paperwoob.sync.paperless_sink import PaperlessSink

    class Waiting:
        def task(self, _task_id: str) -> Any:
            return SimpleNamespace(done=False, status=None, document_id=None)

    account_id = _account_id(db, unsigned_settings, fake_login)
    stop = threading.Event()
    stop.set()
    sink = PaperlessSink(Waiting(), stop=stop, poll_timeout=60)  # type: ignore[arg-type]
    with Session(db) as session:
        session.add(
            Document(
                account_id=account_id,
                remote_id="r1",
                label="Bill",
                status=DocumentStatus.UPLOADED,
                paperless_task_id="t1",
            )
        )
        session.commit()
        account = session.get(Account, account_id)
        assert account is not None
        started = time.monotonic()
        assert sink.finish(session, account)["pending"] == 1
        assert time.monotonic() - started < 5
