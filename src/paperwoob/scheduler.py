"""Scheduled synchronisations and daily maintenance (EF-30, EF-38, J5).

Every account has its own cron job with the random delay of EF-38 (see
``paperwoob.cron``), so accounts sharing a schedule are spread out instead
of all connecting at the same second.

Jobs are rebuilt from the database every minute (and on demand): adding,
disabling or rescheduling an account needs no restart. Scheduled runs are
non-interactive (WM-50): a site asking for a code moves the account to
"login required".
"""

from __future__ import annotations

import logging
import secrets
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.accounts import SECRET_MODE_ASK
from paperwoob.config import Settings
from paperwoob.cron import cron_trigger, validate_cron
from paperwoob.db.models import Account
from paperwoob.enums import AccountStatus, RunTrigger
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault

if TYPE_CHECKING:
    from paperwoob.notifications import Notifier

logger = logging.getLogger(__name__)

#: Global schedule chosen in the interface when the environment does not set it.
SCHEDULE_SETTING: Final = "schedule.global"
#: Daily maintenance, at night, spread by the same jitter as the accounts.
MAINTENANCE_CRON: Final = "20 3 * * *"
RECONCILE_SECONDS: Final = 60
#: A run missed by more than this while paperwoob was stopped is caught up.
CATCH_UP_GRACE: Final = timedelta(hours=1)
_random: Final = secrets.SystemRandom()
#: WM-25: module updates refused because the modules were in use.
UPDATE_RETRIES: Final = 4
UPDATE_RETRY_DELAY: Final = timedelta(minutes=30)
BACKOFF_AFTER: Final = 3
MAX_BACKOFF: Final = timedelta(days=7)
#: Statuses that wait for a human: a scheduled run would only fail again, or
#: lock the account on the website (wrong credentials).
_WAITING: Final = frozenset(
    {
        AccountStatus.DISABLED,
        AccountStatus.INVALID_CREDENTIALS,
        AccountStatus.LOGIN_REQUIRED,
        AccountStatus.ACTION_NEEDED,
        AccountStatus.CONFIG_REVIEW,
        AccountStatus.MODULE_TAMPERED,
    }
)


def global_schedule(session: Session, settings: Settings) -> str:
    """``PAPERWOOB_SCHEDULE`` when set, else the interface choice (EF-65)."""
    if settings.schedule_locked:
        return settings.schedule
    stored = settings_store.get(session, SCHEDULE_SETTING)
    try:
        return validate_cron(stored) if stored else settings.schedule
    except ValueError:
        return settings.schedule


def backoff(account: Account) -> datetime | None:
    """Section 10: after repeated failures (site unavailable...), scheduled
    runs wait longer and longer after the last attempt (1 h, 2 h, 4 h...,
    7 days at most). None: no waiting."""
    failures = account.consecutive_failures
    if failures < BACKOFF_AFTER or account.last_run_at is None:
        return None
    delay = timedelta(hours=2 ** min(failures - BACKOFF_AFTER, 8))
    return account.last_run_at + min(delay, MAX_BACKOFF)


def scheduled(account: Account) -> bool:
    """Accounts that scheduled runs may start on their own."""
    asks = any(mode == SECRET_MODE_ASK for mode in (account.secret_modes or {}).values())
    return account.enabled and account.status not in _WAITING and not asks


class Scheduler:
    def __init__(
        self,
        settings: Settings,
        engine: Engine,
        vault: Vault,
        runner: SyncRunner,
        *,
        maintenance: bool = True,
        notifier: Notifier | None = None,
    ) -> None:
        self.notifier = notifier
        self.settings = settings
        self.engine = engine
        self.vault = vault
        self.runner = runner
        self._timezone = ZoneInfo(settings.timezone)
        self._jitter = int(settings.schedule_jitter.total_seconds())
        self._maintenance = maintenance
        self._lock = threading.Lock()
        self._crons: dict[int, str] = {}
        self._scheduler = BackgroundScheduler(
            timezone=self._timezone,
            daemon=True,
            job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 3600},
        )

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> None:
        self._scheduler.start()
        self.reconcile()
        self.catch_up()
        self._scheduler.add_job(
            self.tick, IntervalTrigger(seconds=RECONCILE_SECONDS), id="reconcile"
        )
        if self._maintenance:
            self._scheduler.add_job(
                self.run_maintenance,
                cron_trigger(MAINTENANCE_CRON, self._timezone, self._jitter),
                id="maintenance",
            )
        logger.info("scheduler started (%d account job(s))", len(self._crons))

    def catch_up(self, now: datetime | None = None) -> list[int]:
        """Jobs live in memory: a run due while paperwoob was stopped (a NAS
        off at that time) happens once now, after a random delay, instead of
        waiting for the next date. Accounts never synchronised are left to
        their first manual run (EF-33)."""
        now = now or datetime.now(UTC)
        late = []
        with self._lock, Session(self.engine) as session:
            for account_id, cron in self.desired(session).items():
                account = session.get(Account, account_id)
                if account is None or account.last_run_at is None:
                    continue
                due = cron_trigger(cron, self._timezone).get_next_fire_time(
                    None, account.last_run_at
                )
                if due is None or due > now - CATCH_UP_GRACE:
                    continue
                delay = _random.uniform(60, max(60, self._jitter))
                self._scheduler.add_job(
                    self.fire,
                    DateTrigger(now + timedelta(seconds=delay)),
                    args=[account_id],
                    id=f"catch-up-{account_id}",
                    replace_existing=True,
                )
                late.append(account_id)
        if late:
            logger.info("%d scheduled run(s) missed while stopped, starting soon", len(late))
        return late

    def shutdown(self) -> None:
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    # ------------------------------------------------------------------ jobs

    def desired(self, session: Session) -> dict[int, str]:
        default = global_schedule(session, self.settings)
        result = {}
        for account in session.scalars(select(Account)):
            if not scheduled(account):
                continue
            try:
                result[account.id] = (
                    validate_cron(account.schedule) if account.schedule else default
                )
            except ValueError:
                logger.warning("account %s: invalid schedule, global one used", account.id)
                result[account.id] = default
        return result

    def tick(self) -> None:
        self.reconcile()
        if self.notifier is not None:
            self.notifier.check()

    def reconcile(self) -> None:
        """Make the account jobs match the database."""
        with self._lock, Session(self.engine) as session:
            wanted = self.desired(session)
            for account_id in set(self._crons) - set(wanted):
                self._remove(account_id)
            for account_id, cron in wanted.items():
                if self._crons.get(account_id) == cron:
                    continue
                self._scheduler.add_job(
                    self.fire,
                    cron_trigger(cron, self._timezone, self._jitter),
                    args=[account_id],
                    id=f"account-{account_id}",
                    replace_existing=True,
                )
                self._crons[account_id] = cron
            self._store_next_runs(session)

    def _store_next_runs(self, session: Session) -> None:
        """EF-60: the dashboard reads the next run of each account from the database."""
        upcoming = self.next_runs()
        for account_id, stored in session.execute(select(Account.id, Account.next_run_at)).all():
            wanted = upcoming.get(account_id)
            if stored == wanted:
                continue
            # Core update keeping updated_at: it dates the account's sync lock.
            session.execute(
                update(Account)
                .where(Account.id == account_id)
                .values(next_run_at=wanted, updated_at=Account.updated_at)
                .execution_options(synchronize_session=False)
            )
        session.commit()

    def _remove(self, account_id: int) -> None:
        job = self._scheduler.get_job(f"account-{account_id}")
        if job is not None:
            job.remove()
        self._crons.pop(account_id, None)

    def fire(self, account_id: int) -> None:
        with Session(self.engine) as session:
            account = session.get(Account, account_id)
            if account is None or not scheduled(account):
                return
            name = account.name
            retry_at = backoff(account)
        if retry_at is not None and retry_at > datetime.now(UTC):
            logger.info("scheduled run of account %s postponed after repeated failures", account_id)
            return
        if self.runner.submit(name, trigger=RunTrigger.SCHEDULE) is None:
            logger.info("scheduled run of account %s skipped: already queued", account_id)
        with self._lock, Session(self.engine) as session:
            self._store_next_runs(session)

    def next_runs(self) -> dict[int, datetime]:
        """Next scheduled run of each account, jitter included (EF-60)."""
        result = {}
        for job in self._scheduler.get_jobs():
            when = getattr(job, "next_run_time", None)  # unset until the scheduler runs
            if job.id.startswith("account-") and when is not None:
                result[int(job.id.removeprefix("account-"))] = when
        return result

    def run_maintenance(self) -> None:
        from paperwoob.maintenance import run_maintenance  # noqa: PLC0415

        try:
            report = run_maintenance(self.settings, self.engine, self.vault, self.runner)
        except Exception:
            logger.exception("daily maintenance failed")
            return
        if report.updates is not None and report.updates.busy:
            self._retry_updates(1)

    def _retry_updates(self, attempt: int) -> None:
        """WM-25: modules in use refuse the swap; try again a little later."""
        if attempt > UPDATE_RETRIES:
            logger.warning("module updates still refused after %d attempts", UPDATE_RETRIES)
            return
        self._scheduler.add_job(
            self.retry_updates,
            DateTrigger(datetime.now(UTC) + UPDATE_RETRY_DELAY),
            args=[attempt],
            id="module-updates-retry",
            replace_existing=True,
        )

    def retry_updates(self, attempt: int) -> None:
        from paperwoob.maintenance import run_updates  # noqa: PLC0415

        try:
            with Session(self.engine) as session:
                report = run_updates(session, self.settings, self.vault, self.runner)
        except Exception:
            logger.exception("module updates failed")
            return
        if report.busy:
            self._retry_updates(attempt + 1)
