"""J5 step 1: scheduler (EF-30, EF-38, EF-60, EF-65) and daily maintenance."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, func, insert, select
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.accounts import AccountService
from paperwoob.config import Settings, load_settings
from paperwoob.cron import _days_of_week, cron_trigger, validate_cron
from paperwoob.db.models import Account, AuditLog, Run
from paperwoob.enums import AccountStatus, RunMode, RunStatus, RunTrigger
from paperwoob.maintenance import purge, run_maintenance
from paperwoob.scheduler import (
    SCHEDULE_SETTING,
    Scheduler,
    backoff,
    global_schedule,
    scheduled,
)
from paperwoob.vault import Vault

MONDAY_NOON = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)  # a Monday


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("1", "mon"),
        ("0", "sun"),
        ("7", "sun"),
        ("1-5", "mon,tue,wed,thu,fri"),
        ("*/2", "sun,tue,thu,sat"),
        ("5-7", "sun,fri,sat"),
        ("sat,SUN", "sun,sat"),
        ("*", "*"),
    ],
)
def test_days_follow_crontab_not_apscheduler(field: str, expected: str) -> None:
    assert _days_of_week(field) == expected


def test_cron_triggers_keep_crontab_semantics() -> None:
    # APScheduler 3 alone would read "1" as Tuesday.
    trigger = cron_trigger("0 6 * * 1", "UTC")
    assert trigger.get_next_fire_time(None, MONDAY_NOON) == datetime(2026, 12, 7, 6, tzinfo=UTC)
    jittered = cron_trigger("0 6 * * *", "UTC", jitter=1800)
    fire = jittered.get_next_fire_time(None, MONDAY_NOON)
    base = datetime(2026, 12, 1, 6, tzinfo=UTC)
    assert base <= fire <= base + timedelta(seconds=1800)
    for bad in ("0 6 * *", "0 6 1 * 1", "0 25 * * *", "0 6 * * 8", "x"):
        with pytest.raises(ValueError):
            validate_cron(bad)


def test_global_schedule_follows_the_environment_first(
    engine: Engine, settings: Settings, base_env: dict[str, str]
) -> None:
    with Session(engine) as db:
        assert not settings.schedule_locked
        assert global_schedule(db, settings) == "0 6 * * 1"
        settings_store.set_value(db, SCHEDULE_SETTING, "30 7 * * *")
        assert global_schedule(db, settings) == "30 7 * * *"
        locked = load_settings({**base_env, "PAPERWOOB_SCHEDULE": "0 5 * * 0"})
        assert locked.schedule_locked and global_schedule(db, locked) == "0 5 * * 0"


class FakeRunner:
    def __init__(self) -> None:
        self.submitted: list[tuple[str, RunTrigger]] = []
        self.fired = threading.Event()

    def submit(self, name: str, *, trigger: RunTrigger = RunTrigger.MANUAL, **_: Any) -> object:
        self.submitted.append((name, trigger))
        self.fired.set()
        return object()


@pytest.fixture
def scheduler(engine: Engine, settings: Settings) -> Iterator[tuple[Scheduler, FakeRunner]]:
    runner = FakeRunner()
    value = Scheduler(settings, engine, Vault(settings.secret_keys), runner, maintenance=False)  # type: ignore[arg-type]
    yield value, runner
    value.shutdown()


def test_accounts_get_their_own_jobs(
    engine: Engine, settings: Settings, scheduler: tuple[Scheduler, FakeRunner]
) -> None:
    sched, runner = scheduler
    with Session(engine) as db:
        service = AccountService(db, Vault(settings.secret_keys))
        weekly = service.create("Weekly", "paperwoob_fake", {"login": "a"})
        daily = service.create("Daily", "paperwoob_fake", {"login": "b"})
        daily.schedule = "15 8 * * *"
        asking = service.create("Asking", "paperwoob_fake", {}, {"password": "ask"})
        locked = service.create("Locked", "paperwoob_fake", {"login": "c"})
        locked.status = AccountStatus.INVALID_CREDENTIALS
        db.commit()
        ids = {a.name: a.id for a in (weekly, daily, asking, locked)}
        assert not scheduled(asking) and not scheduled(locked)
    sched.start()
    runs = sched.next_runs()
    assert set(runs) == {ids["Weekly"], ids["Daily"]}
    assert runs[ids["Daily"]].hour == 8 and runs[ids["Weekly"]].weekday() == 0
    with Session(engine) as db:
        stored = {a.name: a.next_run_at for a in db.scalars(select(Account))}
        assert stored["Weekly"] is not None and stored["Asking"] is None

    # Changes are picked up without a restart.
    with Session(engine) as db:
        db.get(Account, ids["Weekly"]).enabled = False  # type: ignore[union-attr]
        db.commit()
    sched.reconcile()
    assert set(sched.next_runs()) == {ids["Daily"]}

    sched.fire(ids["Daily"])
    assert runner.submitted == [("Daily", RunTrigger.SCHEDULE)]
    sched.fire(ids["Weekly"])  # disabled meanwhile: nothing
    assert len(runner.submitted) == 1


def test_purge_applies_the_retention_periods(engine: Engine, settings: Settings) -> None:
    old = datetime.now(UTC) - timedelta(days=400)
    with Session(engine) as db:
        db.add_all(
            [
                Run(
                    trigger=RunTrigger.SCHEDULE,
                    mode=RunMode.NORMAL,
                    status=RunStatus.SUCCEEDED,
                    created_at=old,
                ),
                Run(trigger=RunTrigger.SCHEDULE, mode=RunMode.NORMAL, status=RunStatus.SUCCEEDED),
            ]
        )
        db.execute(insert(AuditLog).values(actor="t", event="old", created_at=old))
        db.execute(insert(AuditLog).values(actor="t", event="recent"))
        db.commit()
        assert purge(db, settings) == (1, 1)
        assert db.scalar(select(AuditLog.event).where(AuditLog.event == "recent"))
        assert db.scalar(select(func.count()).select_from(Run)) == 1


def test_daily_maintenance_runs_offline_when_updates_are_off(
    engine: Engine, base_env: dict[str, str]
) -> None:
    off = load_settings({**base_env, "PAPERWOOB_WOOB_UPDATE_POLICY": "off"})
    report = run_maintenance(off, engine, Vault(off.secret_keys), None)
    assert report.failures == []
    assert report.integrity is not None and report.integrity.ok
    assert report.updates is not None and report.updates.skipped


def test_failing_accounts_back_off(
    engine: Engine, settings: Settings, scheduler: tuple[Scheduler, FakeRunner]
) -> None:
    sched, runner = scheduler
    with Session(engine) as db:
        account = AccountService(db, Vault(settings.secret_keys)).create(
            "Flaky", "paperwoob_fake", {"login": "f"}
        )
        account.consecutive_failures = 2
        account.last_run_at = datetime.now(UTC) - timedelta(minutes=5)
        db.commit()
        assert backoff(account) is None
        account.consecutive_failures = 3
        assert backoff(account) == account.last_run_at + timedelta(hours=1)
        account.consecutive_failures = 5
        assert backoff(account) == account.last_run_at + timedelta(hours=4)
        account.consecutive_failures = 40
        assert backoff(account) == account.last_run_at + timedelta(days=7)
        db.commit()
        account_id = account.id
    sched.fire(account_id)
    assert runner.submitted == []  # postponed (section 10)
    with Session(engine) as db:
        stored = db.get(Account, account_id)
        assert stored is not None
        stored.last_run_at = datetime.now(UTC) - timedelta(days=8)
        db.commit()
    sched.fire(account_id)
    assert runner.submitted == [("Flaky", RunTrigger.SCHEDULE)]


def test_tick_looks_for_events(engine: Engine, settings: Settings) -> None:
    checks: list[str] = []

    class Probe:
        def check(self) -> None:
            checks.append("check")

    sched = Scheduler(
        settings,
        engine,
        Vault(settings.secret_keys),
        FakeRunner(),  # type: ignore[arg-type]
        maintenance=False,
        notifier=Probe(),  # type: ignore[arg-type]
    )
    sched.tick()
    assert checks == ["check"]


def test_runner_reports_each_finished_run(engine: Engine, settings: Settings) -> None:
    from paperwoob.sync.runner import NotConfigured, SyncRunner

    def no_paperless(_stack: object) -> Any:
        raise NotConfigured("Paperless is not configured")

    runner = SyncRunner(settings, engine, Vault(settings.secret_keys), sink_factory=no_paperless)
    done = threading.Event()
    runner.after_run = done.set
    try:
        assert runner.submit("missing") is not None
        assert done.wait(5)
    finally:
        runner.shutdown()


@pytest.mark.parametrize(
    ("field", "expected"),
    [("7-7", "sun"), ("1/2", "sun,mon,wed,fri"), ("6-7", "sun,sat")],
)
def test_day_ranges_follow_cronie(field: str, expected: str) -> None:
    assert _days_of_week(field) == expected


@pytest.mark.parametrize("expression", ["0 6 31 2 *", "0 6 * * sat-sun", "0 6 * * 5-2"])
def test_expressions_that_never_run_are_refused(expression: str) -> None:
    with pytest.raises(ValueError):
        validate_cron(expression)


def test_storing_next_runs_keeps_the_sync_lock_date(
    engine: Engine, settings: Settings, scheduler: tuple[Scheduler, FakeRunner]
) -> None:
    sched, _ = scheduler
    with Session(engine) as db:
        account = AccountService(db, Vault(settings.secret_keys)).create(
            "Locked", "paperwoob_fake", {"login": "l"}
        )
        db.commit()
        account_id, before = account.id, account.updated_at
    sched.start()
    with Session(engine) as db:
        stored = db.get(Account, account_id)
        assert stored is not None and stored.next_run_at is not None
        assert stored.updated_at == before


def test_missed_runs_are_caught_up(
    engine: Engine, settings: Settings, scheduler: tuple[Scheduler, FakeRunner]
) -> None:
    sched, _ = scheduler
    now = datetime.now(UTC)
    with Session(engine) as db:
        service = AccountService(db, Vault(settings.secret_keys))
        late = service.create("Late", "paperwoob_fake", {"login": "a"})
        late.schedule = "0 6 * * *"
        late.last_run_at = now - timedelta(days=3)
        fresh = service.create("Fresh", "paperwoob_fake", {"login": "b"})
        fresh.schedule = "0 6 * * *"
        fresh.last_run_at = now - timedelta(minutes=5)
        never = service.create("Never", "paperwoob_fake", {"login": "c"})
        db.commit()
        ids = late.id, fresh.id, never.id
    sched._scheduler.start()
    assert sched.catch_up(now) == [ids[0]]


def test_busy_module_updates_are_tried_again(
    engine: Engine, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from paperwoob import maintenance
    from paperwoob.modules.management import UpdateReport

    reports = [UpdateReport(busy=["ameli"]), UpdateReport()]
    monkeypatch.setattr(maintenance, "run_updates", lambda *_a: reports.pop(0))
    sched = Scheduler(
        settings, engine, Vault(settings.secret_keys), FakeRunner(), maintenance=False
    )  # type: ignore[arg-type]
    sched._scheduler.start()
    try:
        sched._retry_updates(1)
        assert sched._scheduler.get_job("module-updates-retry") is not None
        sched.retry_updates(1)  # still busy: planned again
        assert sched._scheduler.get_job("module-updates-retry") is not None
        sched._scheduler.remove_job("module-updates-retry")
        sched.retry_updates(2)  # done
        assert sched._scheduler.get_job("module-updates-retry") is None
        sched._retry_updates(5)
        assert sched._scheduler.get_job("module-updates-retry") is None
    finally:
        sched.shutdown()


def test_a_failing_maintenance_task_does_not_spoil_the_next(
    engine: Engine, base_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from paperwoob import maintenance

    off = load_settings({**base_env, "PAPERWOOB_WOOB_UPDATE_POLICY": "off"})

    def broken(session: Session, *_a: Any, **_k: Any) -> Any:
        session.execute(insert(AuditLog).values(actor="t", event="half-done"))
        raise RuntimeError("boom")

    monkeypatch.setattr(maintenance, "verify_installed", broken)
    report = run_maintenance(off, engine, Vault(off.secret_keys), None)
    assert report.failures == ["integrity"]
    with Session(engine) as db:
        assert db.scalar(select(AuditLog).where(AuditLog.event == "half-done")) is None
