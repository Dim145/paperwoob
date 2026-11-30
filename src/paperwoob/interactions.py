"""Questions asked by a website during an interactive login (EF-51, EF-52).

The question goes to the database (``pending_interactions``: its kind, the
website's message and the fields to fill), so that the account page can show
it. The answer never does (ES-40): it is handed in memory to the run waiting
for it, then forgotten. A question nobody answers within ten minutes expires
and the account goes back to "login required"; so does a cancelled one.

The run waits in its own thread (``SyncRunner``); the worker's time limit is
paused meanwhile (``WorkerSession``).
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from paperwoob.db.models import PendingInteraction
from paperwoob.enums import ErrorKind, InteractionKind
from paperwoob.messages import N_
from paperwoob.providers.base import ProviderError, Question
from paperwoob.worker.client import InteractionHandler

logger = logging.getLogger(__name__)

#: EF-52: how long a question waits for its answer.
TIMEOUT: Final = timedelta(minutes=10)
MAX_ANSWER_LENGTH: Final = 4000

# Stored as the account's status message, translated when shown.
EXPIRED_MESSAGE: Final = N_("The website's question was not answered within 10 minutes.")
CANCELLED_MESSAGE: Final = N_("Login cancelled.")
REFUSED_MESSAGE: Final = N_("The website refused the answer to its question.")


@dataclass
class _Waiter:
    account_id: int
    keys: frozenset[str]
    event: threading.Event = field(default_factory=threading.Event)
    answers: dict[str, str] | None = None
    cancelled: bool = False


class InteractionBroker:
    def __init__(self, engine: Engine, *, timeout: timedelta = TIMEOUT) -> None:
        self.engine = engine
        self.timeout = timeout
        self._lock = threading.Lock()
        self._waiting: dict[int, _Waiter] = {}

    def clear_stale(self) -> None:
        """At start-up no run waits for anything: drop what a previous process left."""
        with Session(self.engine) as session:
            session.execute(delete(PendingInteraction))
            session.commit()

    # ------------------------------------------------------------------ run side

    def handler(self, account_id: int) -> InteractionHandler:
        """The interaction handler of one interactive run of ``account_id``."""

        def ask(question: Question) -> dict[str, str] | None:
            return self._ask(account_id, question)

        return ask

    def _ask(self, account_id: int, question: Question) -> dict[str, str]:
        prompt = question.prompt
        if question.kind is InteractionKind.APP_VALIDATION and question.medium_label:
            prompt = f"{prompt} ({question.medium_label})" if prompt else question.medium_label
        with Session(self.engine) as session:
            row = PendingInteraction(
                account_id=account_id,
                kind=question.kind,
                prompt=prompt[:MAX_ANSWER_LENGTH],
                fields=[f.model_dump(mode="json") for f in question.fields],
                expires_at=datetime.now(UTC) + self.timeout,
            )
            session.add(row)
            session.commit()
            interaction_id = row.id
        waiter = _Waiter(account_id, frozenset(f.key for f in question.fields))
        with self._lock:
            self._waiting[interaction_id] = waiter
        try:
            waiter.event.wait(self.timeout.total_seconds())
        finally:
            with self._lock:
                self._waiting.pop(interaction_id, None)
            with Session(self.engine) as session:
                session.execute(
                    delete(PendingInteraction).where(PendingInteraction.id == interaction_id)
                )
                session.commit()
        answers, waiter.answers = waiter.answers, None
        if waiter.cancelled:
            raise ProviderError(ErrorKind.INTERACTION_REQUIRED, CANCELLED_MESSAGE)
        if answers is None:
            logger.info("account %s: question expired", account_id)
            raise ProviderError(ErrorKind.INTERACTION_REQUIRED, EXPIRED_MESSAGE)
        return answers

    def cancel_all(self) -> int:
        """At shutdown: every waiting run ends now (login cancelled)."""
        with self._lock:
            waiters = [w for w in self._waiting.values() if not w.event.is_set()]
            for waiter in waiters:
                waiter.cancelled = True
                waiter.event.set()
        return len(waiters)

    # ------------------------------------------------------------------ interface side

    def pending(self, session: Session, account_id: int) -> PendingInteraction | None:
        """The question waiting for an answer, if a run waits for it."""
        with self._lock:
            live = {i for i, w in self._waiting.items() if w.account_id == account_id}
        if not live:
            return None
        return session.scalar(
            select(PendingInteraction)
            .where(
                PendingInteraction.account_id == account_id,
                PendingInteraction.id.in_(live),
                PendingInteraction.expires_at > datetime.now(UTC),
            )
            .order_by(PendingInteraction.id.desc())
        )

    def waiting(self, account_id: int) -> bool:
        with self._lock:
            return any(w.account_id == account_id for w in self._waiting.values())

    def answer(self, account_id: int, interaction_id: int, values: dict[str, Any]) -> bool:
        """Hand the answers to the waiting run; False when nothing waits."""
        with self._lock:
            waiter = self._waiting.get(interaction_id)
            if waiter is None or waiter.account_id != account_id or waiter.event.is_set():
                return False
            waiter.answers = {
                key: str(value)[:MAX_ANSWER_LENGTH]
                for key, value in values.items()
                if key in waiter.keys
            }
            waiter.event.set()
        return True

    def cancel(self, account_id: int, interaction_id: int) -> bool:
        with self._lock:
            waiter = self._waiting.get(interaction_id)
            if waiter is None or waiter.account_id != account_id or waiter.event.is_set():
                return False
            waiter.cancelled = True
            waiter.event.set()
        return True
