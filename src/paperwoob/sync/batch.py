"""Runs queued before they start, and global runs (EF-81, EF-82).

The API answers at once with the id of the run it started: the run row is
created as ``queued`` and handed to the engine, which fills it in. A global
synchronisation is a run without account whose children are the runs of
each account; it ends with the last of them, with their counters added up.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from paperwoob.db.models import Account, Run
from paperwoob.enums import RunMode, RunStatus, RunTrigger

ACTIVE: Final = frozenset({RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_INTERACTION})
_MAX_REASON: Final = 500


def _now() -> datetime:
    return datetime.now(UTC)


def queue_run(
    session: Session, account: Account, trigger: RunTrigger, parent: Run | None = None
) -> Run:
    """A queued run of ``account``. Flushes, does not commit."""
    run = Run(
        account_id=account.id,
        trigger=trigger,
        mode=RunMode.NORMAL,
        status=RunStatus.QUEUED,
        parent_id=parent.id if parent is not None else None,
    )
    session.add(run)
    session.flush()
    return run


def global_run(session: Session, trigger: RunTrigger) -> Run:
    """The parent of the runs of one global synchronisation. Flushes."""
    run = Run(
        account_id=None,
        trigger=trigger,
        mode=RunMode.NORMAL,
        status=RunStatus.RUNNING,
        started_at=_now(),
    )
    session.add(run)
    session.flush()
    return run


def cancel_queued(session: Session, run_id: int, reason: str) -> None:
    """A queued run that will never start (refused, busy...). Commits."""
    run = session.get(Run, run_id)
    if run is None or run.status is not RunStatus.QUEUED:
        return
    run.status = RunStatus.CANCELLED
    run.finished_at = _now()
    run.log = f"not started: {reason}"[:_MAX_REASON]
    session.commit()
    if run.parent_id is not None:
        finish_parent(session, run.parent_id)


def finish_parent(session: Session, parent_id: int) -> None:
    """Close a global run once none of its children is active. Commits."""
    parent = session.get(Run, parent_id)
    if parent is None or parent.status not in ACTIVE:
        return
    children = list(session.scalars(select(Run).where(Run.parent_id == parent_id)))
    if any(child.status in ACTIVE for child in children):
        return
    totals: Counter[str] = Counter()
    for child in children:
        for key, value in (child.counters or {}).items():
            if isinstance(value, int) and not isinstance(value, bool):
                totals[key] += value
    statuses = Counter(child.status for child in children)
    totals["accounts"] = len(children)
    totals["failed_accounts"] = statuses[RunStatus.FAILED]
    totals["cancelled_accounts"] = statuses[RunStatus.CANCELLED]
    succeeded = statuses[RunStatus.SUCCEEDED]
    if succeeded == len(children):
        parent.status = RunStatus.SUCCEEDED
    elif succeeded or statuses[RunStatus.PARTIAL]:
        parent.status = RunStatus.PARTIAL
    else:
        parent.status = RunStatus.FAILED
    parent.counters = dict(totals)
    parent.finished_at = _now()
    session.commit()


def after_run(engine: Engine, run_id: int) -> None:
    """Called once a queued run is over, whatever happened to it."""
    with Session(engine) as session:
        run = session.get(Run, run_id)
        if run is None:
            return
        if run.status is RunStatus.QUEUED:
            cancel_queued(session, run_id, "the run did not start")
        elif run.parent_id is not None:
            finish_parent(session, run.parent_id)


def abandon_unfinished(engine: Engine, stale_before: datetime) -> int:
    """At start-up: queued runs belonged to the previous process's queue and
    end as cancelled; runs started before ``stale_before`` (twice the worker
    time limit) as failed. Global runs then end with their children. Returns
    how many runs were closed."""
    with Session(engine) as session:
        now = _now()
        closed = session.execute(
            update(Run)
            .where(Run.status == RunStatus.QUEUED, Run.account_id.is_not(None))
            .values(status=RunStatus.CANCELLED, finished_at=now, log="not started: restart")
        )
        stale = session.execute(
            update(Run)
            .where(
                Run.status.in_([RunStatus.RUNNING, RunStatus.WAITING_INTERACTION]),
                Run.account_id.is_not(None),
                Run.started_at < stale_before,
            )
            .values(status=RunStatus.FAILED, finished_at=now)
        )
        session.commit()
        parents = session.scalars(
            select(Run.id).where(Run.account_id.is_(None), Run.status.in_(ACTIVE))
        ).all()
        for parent_id in parents:
            finish_parent(session, parent_id)
        return int(getattr(closed, "rowcount", 0) or 0) + int(getattr(stale, "rowcount", 0) or 0)
