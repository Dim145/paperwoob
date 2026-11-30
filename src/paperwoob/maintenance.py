"""Daily maintenance run by the scheduler (J5).

- WM-26: integrity of the installed modules, every day as well as before
  each worker start.
- WM-23 / WM-25: module updates following each module's policy, then the
  accounts whose module was failing or altered run again.
- ES-31: the rights of the Paperless token are checked again (an
  administration token raises an alert).
- ES-43: run logs older than ``PAPERWOOB_LOG_RETENTION_DAYS`` and audit
  entries older than ``PAPERWOOB_AUDIT_RETENTION_DAYS`` are deleted; expired
  login questions are dropped.

Each task is independent: one failing does not stop the others.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from paperwoob.config import Settings
from paperwoob.db.models import AuditLog, PendingInteraction, Run
from paperwoob.enums import RunTrigger
from paperwoob.modules.integrity import IntegrityReport, verify_installed
from paperwoob.modules.management import UpdateReport, update_modules
from paperwoob.paperless.configure import check as check_paperless
from paperwoob.paperless.target import resolve_target
from paperwoob.sync.runner import SyncRunner
from paperwoob.vault import Vault

logger = logging.getLogger(__name__)

ACTOR = "daily-maintenance"


@dataclass
class MaintenanceReport:
    integrity: IntegrityReport | None = None
    updates: UpdateReport | None = None
    deleted_runs: int = 0
    deleted_audit: int = 0
    failures: list[str] = field(default_factory=list)


def _task(
    report: MaintenanceReport, session: Session, name: str, action: Callable[[], None]
) -> None:
    try:
        action()
    except Exception:
        logger.exception("daily maintenance: %s failed", name)
        report.failures.append(name)
        # Neither a failed transaction nor half-done changes reach the next task.
        session.rollback()


def purge(session: Session, settings: Settings, now: datetime | None = None) -> tuple[int, int]:
    """ES-43: delete what is older than the retention periods. Commits."""
    now = now or datetime.now(UTC)
    runs = session.execute(
        delete(Run).where(Run.created_at < now - timedelta(days=settings.log_retention_days))
    )
    # The database refuses to delete audit rows younger than the minimum
    # retention (trigger): the setting cannot go below it either.
    audit = session.execute(
        delete(AuditLog).where(
            AuditLog.created_at < now - timedelta(days=settings.audit_retention_days)
        )
    )
    session.execute(delete(PendingInteraction).where(PendingInteraction.expires_at < now))
    session.commit()
    return int(getattr(runs, "rowcount", 0) or 0), int(getattr(audit, "rowcount", 0) or 0)


def run_updates(
    session: Session, settings: Settings, vault: Vault, runner: SyncRunner | None
) -> UpdateReport:
    """WM-23/WM-25: updates following the policies, then failing accounts run again."""
    report = update_modules(
        session, settings, actor="auto-update", honour_policies=True, vault=vault
    )
    if runner is not None:
        for name in report.relaunch:
            runner.submit(name, trigger=RunTrigger.SCHEDULE)
    return report


def run_maintenance(
    settings: Settings, engine: Engine, vault: Vault, runner: SyncRunner | None
) -> MaintenanceReport:
    report = MaintenanceReport()
    with Session(engine) as session:

        def integrity() -> None:
            report.integrity = verify_installed(session, settings, actor=ACTOR)

        def updates() -> None:
            report.updates = run_updates(session, settings, vault, runner)

        def paperless() -> None:
            if resolve_target(settings, session, vault) is not None:
                check_paperless(session, vault, settings)
                session.commit()

        def retention() -> None:
            report.deleted_runs, report.deleted_audit = purge(session, settings)

        _task(report, session, "integrity", integrity)
        _task(report, session, "module updates", updates)
        _task(report, session, "Paperless rights", paperless)
        _task(report, session, "retention", retention)
    logger.info(
        "daily maintenance done: %d run log(s) and %d audit entr(ies) purged%s",
        report.deleted_runs,
        report.deleted_audit,
        f", failed: {', '.join(report.failures)}" if report.failures else "",
    )
    return report
