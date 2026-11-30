"""Background execution of synchronisations started from the interface (EF-31).

Synchronisations run in a small thread pool, at most
``PAPERWOOB_MAX_CONCURRENT_SYNCS`` at a time (EF-35); the per-account lock of
the engine still guarantees that an account never runs twice. Runs started
here are non-interactive unless an interaction handler is given: a site
asking for a code then moves the account to "login required" (EF-50), and
the "Log in" button runs it interactively (EF-51).
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from paperwoob.config import Settings
from paperwoob.diagnostics import DiagnosticStore
from paperwoob.enums import RunTrigger
from paperwoob.paperless.client import PaperlessClient
from paperwoob.paperless.target import resolve_target
from paperwoob.sync import batch
from paperwoob.sync.engine import SyncBusy, SyncEngine, SyncRefused
from paperwoob.sync.paperless_sink import PaperlessSink
from paperwoob.sync.sinks import DiagnosticSink, Sink
from paperwoob.vault import Vault
from paperwoob.worker.client import InteractionHandler

logger = logging.getLogger(__name__)

#: Builds the sink of one run; registers what must be closed afterwards.
SinkFactory = Callable[[ExitStack], Sink]


class NotConfigured(RuntimeError):  # noqa: N818
    """Paperless is not configured yet."""


class SyncRunner:
    def __init__(
        self,
        settings: Settings,
        engine: Engine,
        vault: Vault,
        *,
        sink_factory: SinkFactory | None = None,
    ) -> None:
        self.settings = settings
        self.engine = engine
        self.vault = vault
        self.sink_factory = sink_factory or self._paperless_sink
        self._pool = ThreadPoolExecutor(
            max_workers=settings.max_concurrent_syncs, thread_name_prefix="sync"
        )
        self._lock = threading.Lock()
        self._queued: set[str] = set()
        #: Diagnostic archives waiting for their single download (spec 4.7).
        self.diagnostics = DiagnosticStore()
        #: Set at shutdown: runs stop following Paperless tasks.
        self.stopping = threading.Event()
        #: Called after each run (the server checks for events to notify).
        self.after_run: Callable[[], None] | None = None

    def _paperless_sink(self, stack: ExitStack) -> Sink:
        with Session(self.engine) as session:
            target = resolve_target(self.settings, session, self.vault)
        if target is None:
            raise NotConfigured("Paperless is not configured")
        client = stack.enter_context(PaperlessClient(target))
        return PaperlessSink(client, stop=self.stopping)

    def is_queued(self, account_name: str) -> bool:
        with self._lock:
            return account_name in self._queued

    def submit(
        self,
        account_name: str,
        *,
        dry_run: bool = False,
        trigger: RunTrigger = RunTrigger.MANUAL,
        asked_secrets: dict[str, str] | None = None,
        diagnostic: bool = False,
        capture_http: bool = False,
        interaction_handler: InteractionHandler | None = None,
        run_id: int | None = None,
    ) -> Future[None] | None:
        """Queue a run; returns None when this account is already queued.

        With ``interaction_handler`` the run is interactive (EF-51): the
        website's questions go to the handler instead of failing the run.
        ``run_id``: a queued run created beforehand (``paperwoob.sync.batch``),
        which ends as cancelled if the run cannot start."""
        with self._lock:
            if account_name in self._queued:
                return None
            self._queued.add(account_name)
        if diagnostic:
            self.diagnostics.discard(account_name)
        try:
            return self._pool.submit(
                self._run,
                account_name,
                dry_run,
                trigger,
                dict(asked_secrets or {}),
                diagnostic=diagnostic,
                capture_http=capture_http,
                handler=interaction_handler,
                run_id=run_id,
            )
        except RuntimeError:  # pool shut down
            with self._lock:
                self._queued.discard(account_name)
            return None

    def _run(
        self,
        account_name: str,
        dry_run: bool,
        trigger: RunTrigger,
        asked: dict[str, str],
        *,
        diagnostic: bool = False,
        capture_http: bool = False,
        handler: InteractionHandler | None = None,
        run_id: int | None = None,
    ) -> None:
        try:
            with ExitStack() as stack:
                sink = DiagnosticSink() if diagnostic else self.sink_factory(stack)
                engine = SyncEngine(self.settings, self.engine, self.vault, sink, server=True)
                report = engine.sync(
                    account_name,
                    trigger=trigger,
                    dry_run=dry_run,
                    asked_secrets=asked,
                    diagnostic=diagnostic,
                    capture_http=capture_http,
                    interaction_handler=handler,
                    run_id=run_id,
                )
                logger.info("run #%d finished: %s", report.run_id, report.status.value)
                if report.diagnostic_archive is not None:
                    self.diagnostics.put(account_name, report.diagnostic_archive)
                    report.diagnostic_archive = None
        except (SyncBusy, SyncRefused, NotConfigured) as exc:
            logger.warning("synchronisation not started: %s", exc)
            if run_id is not None:
                with Session(self.engine) as session:
                    batch.cancel_queued(session, run_id, str(exc))
        except Exception:
            logger.exception("synchronisation failed unexpectedly")
        finally:
            asked.clear()
            if run_id is not None:
                try:
                    batch.after_run(self.engine, run_id)
                except Exception:
                    logger.exception("run #%d could not be closed", run_id)
            with self._lock:
                self._queued.discard(account_name)
            if self.after_run is not None:
                self.after_run()

    def wait_idle(self, timeout: float) -> bool:
        """Wait until no run is queued or running (tests, graceful shutdown)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if not self._queued:
                    return True
            time.sleep(0.05)
        return False

    def shutdown(self) -> None:
        self.stopping.set()
        self._pool.shutdown(wait=False, cancel_futures=True)
