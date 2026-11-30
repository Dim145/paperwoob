"""Synchronisation of one account (EF-32 to EF-37, section 10).

Steps, in a single worker session: login, active subscriptions, documents of
the selected types, filtering of known documents, download, delivery to the
sink. The main process decides what to download; the worker never sees the
database.
"""

from __future__ import annotations

import contextlib
import logging
import shutil
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from sqlalchemy import Engine, or_, select, update
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.accounts import AccountService, backend_name
from paperwoob.config import Settings
from paperwoob.db.models import Account, Document, Module, Run, Subscription
from paperwoob.diagnostics import (
    bug_report_trace,
    build_archive,
    clean_har,
    clean_text,
    secret_variants,
)
from paperwoob.enums import (
    AccountStatus,
    DocumentStatus,
    ErrorKind,
    InitialImportMode,
    RunMode,
    RunStatus,
    RunTrigger,
)
from paperwoob.logging_setup import redact
from paperwoob.module_paths import ModuleNotInstalledError, module_dirs, woob_core_version
from paperwoob.modules.integrity import ModulesBusyError, ModuleTamperedError, modules_in_use
from paperwoob.paperless.client import PaperlessError, PaperlessRejected
from paperwoob.providers.base import (
    ProviderError,
    Question,
    RemoteDocument,
    RemoteSubscription,
)
from paperwoob.sync.sinks import DeliveryTarget, Sink
from paperwoob.vault import Vault
from paperwoob.worker.client import InteractionHandler, WorkerOptions, WorkerSession

logger = logging.getLogger(__name__)

#: A document failing transiently this many times becomes permanent (spec 9).
MAX_ATTEMPTS: Final = 5
#: Consecutive worker failures before the module is considered broken (section 10).
WORKER_FAILURES_BEFORE_MODULE_ERROR: Final = 3
_MAX_LOG: Final = 200_000
_MAX_PLANNED_IN_LOG: Final = 500

#: Documents never fetched again automatically.
FINAL_STATUSES: Final = frozenset(
    {
        DocumentStatus.IMPORTED,
        DocumentStatus.IMPORTED_DUPLICATE,
        DocumentStatus.UNAVAILABLE,
        DocumentStatus.SKIPPED,
        DocumentStatus.FAILED_PERMANENT,
    }
)
#: Errors that end the whole session rather than one document.
_SESSION_ERRORS: Final = frozenset(
    {
        ErrorKind.INVALID_CREDENTIALS,
        ErrorKind.ACTION_NEEDED,
        ErrorKind.INTERACTION_REQUIRED,
        ErrorKind.CAPTCHA,
        ErrorKind.CONFIG_REVIEW,
        ErrorKind.MODULE_TAMPERED,
    }
)


class SyncBusy(RuntimeError):  # noqa: N818
    """Another synchronisation of this account is running (EF-35)."""


class SyncRefused(RuntimeError):  # noqa: N818
    """The account cannot be synchronised in this mode (disabled, manual only...)."""


@dataclass(slots=True)
class PlannedDocument:
    subscription: str
    label: str
    date: str | None
    type: str | None
    #: What the sink would do: computed title and classification (EF-34).
    details: dict[str, object] = field(default_factory=dict)


#: Name of the global Paperless alert (spec section 10).
PAPERLESS_ALERT: Final = "paperless"


@dataclass(slots=True)
class SyncReport:
    run_id: int
    status: RunStatus
    counters: dict[str, int] = field(default_factory=dict)
    error: ProviderError | None = None
    planned: list[PlannedDocument] = field(default_factory=list)
    sandbox: dict[str, Any] = field(default_factory=dict)
    #: Diagnostic runs only: the cleaned ZIP handed to the administrator once.
    diagnostic_archive: bytes | None = field(default=None, repr=False)
    diagnostic_files: dict[str, bytes] = field(default_factory=dict, repr=False)
    worker_log: list[str] = field(default_factory=list, repr=False)


def _now() -> datetime:
    return datetime.now(UTC)


def _close_run(
    session: Session,
    account: Account,
    run: Run,
    report: SyncReport,
    log: list[str],
    *,
    dry_run: bool,
) -> None:
    if not dry_run:
        account.last_run_at = _now()
    # EF-34: the simulation result stays readable in the run log.
    log.extend(_planned_lines(report))
    run.status = report.status
    run.finished_at = _now()
    run.counters = dict(report.counters)
    run.log = redact("\n".join(log))[-_MAX_LOG:]
    error = report.error
    if error is not None and error.kind is ErrorKind.MODULE_ERROR and error.traceback:
        module = session.get(Module, account.module)
        run.bug_report = {
            "exception": error.exception[:64],
            "trace": bug_report_trace(error.traceback),
            "module_version": module.installed_version if module else None,
            "woob": woob_core_version(),
        }
    session.commit()


def _planned_lines(report: SyncReport) -> list[str]:
    lines = []
    for planned in report.planned[:_MAX_PLANNED_IN_LOG]:
        details = ", ".join(f"{k}={v}" for k, v in planned.details.items())
        lines.append(
            f"would import: [{planned.subscription}] {planned.date or '-'} "
            f"{planned.label} ({planned.type or '?'}) {details}".rstrip()
        )
    return lines


def _run_mode(*, dry_run: bool, diagnostic: bool) -> RunMode:
    if diagnostic:
        return RunMode.DIAGNOSTIC
    return RunMode.DRY_RUN if dry_run else RunMode.NORMAL


def status_after_error(kind: ErrorKind, previous: AccountStatus, consecutive: int) -> AccountStatus:
    """Account status after a failed synchronisation (section 10)."""
    mapping = {
        ErrorKind.INVALID_CREDENTIALS: AccountStatus.INVALID_CREDENTIALS,
        ErrorKind.ACTION_NEEDED: AccountStatus.ACTION_NEEDED,
        ErrorKind.CAPTCHA: AccountStatus.ACTION_NEEDED,
        ErrorKind.INTERACTION_REQUIRED: AccountStatus.LOGIN_REQUIRED,
        ErrorKind.MODULE_ERROR: AccountStatus.MODULE_ERROR,
        ErrorKind.MODULE_TAMPERED: AccountStatus.MODULE_TAMPERED,
        ErrorKind.CONFIG_REVIEW: AccountStatus.CONFIG_REVIEW,
        ErrorKind.REPOSITORY_UNTRUSTED: AccountStatus.MODULE_ERROR,
    }
    if kind in mapping:
        return mapping[kind]
    if kind is ErrorKind.WORKER_FAILURE and consecutive >= WORKER_FAILURES_BEFORE_MODULE_ERROR:
        return AccountStatus.MODULE_ERROR
    # Temporary problems (site or Paperless unavailable, isolated worker crash).
    return previous if previous is not AccountStatus.SYNCING else AccountStatus.OK


def _start_run(
    session: Session,
    account: Account,
    trigger: RunTrigger,
    mode: RunMode,
    run_id: int | None,
    *,
    previous: AccountStatus,
    server: bool,
) -> Run:
    """The run row, created now or queued beforehand (API). Commits."""
    queued = session.get(Run, run_id) if run_id is not None else None
    run = queued if queued is not None and queued.account_id == account.id else Run()
    run.account_id = account.id
    run.trigger = trigger
    run.mode = mode
    run.status = RunStatus.RUNNING
    run.started_at = _now()
    run.by_server = server
    run.previous_status = previous.value
    session.add(run)
    session.commit()
    return run


def _remembering(
    handler: InteractionHandler, keys: set[str], session: Session, account: Account, run: Run
) -> InteractionHandler:
    """Note the fields the website asked for during an interactive run; the
    run shows "waiting for an answer" meanwhile, and the account's lock is
    refreshed after the wait (it is taken over when it looks stale)."""

    def ask(question: Question) -> dict[str, str] | None:
        keys.update(f.key for f in question.fields)
        run.status = RunStatus.WAITING_INTERACTION
        session.commit()
        try:
            return handler(question)
        finally:
            run.status = RunStatus.RUNNING
            account.updated_at = _now()
            session.commit()

    return ask


def _refused_answer(error: ProviderError, asked_keys: set[str]) -> ProviderError:
    """A wrong verification code is not a wrong password (EF-51).

    Modules report it as invalid credentials naming the code field: the
    account then needs a new login, not new credentials."""
    bad = set(error.bad_fields or ())
    if error.kind is ErrorKind.INVALID_CREDENTIALS and bad and bad <= asked_keys:
        from paperwoob.interactions import REFUSED_MESSAGE  # noqa: PLC0415

        return ProviderError(ErrorKind.INTERACTION_REQUIRED, REFUSED_MESSAGE)
    return error


def worker_options(settings: Settings) -> WorkerOptions:
    return WorkerOptions(
        timeout=settings.worker_timeout,
        memory_limit=settings.worker_memory_limit,
        sandbox=settings.worker_sandbox.value,
        timezone=settings.timezone,
    )


def _string_leaves(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _string_leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from _string_leaves(item)


class SyncEngine:
    def __init__(
        self,
        settings: Settings,
        engine: Engine,
        vault: Vault,
        sink: Sink,
        *,
        extra_module_dirs: Sequence[Path] = (),
        options: WorkerOptions | None = None,
        server: bool = False,
    ) -> None:
        self.settings = settings
        #: Runs of the server are closed when it restarts (``batch``).
        self.server = server
        self.engine = engine
        self.vault = vault
        self.sink = sink
        # Fails early (UnsignedModulesRefused) when local modules are not allowed.
        module_dirs(settings, extra_module_dirs)
        self.extra_module_dirs = tuple(extra_module_dirs)
        self.options = options or worker_options(settings)

    # ------------------------------------------------------------------ locking (EF-35)

    def _acquire(self, session: Session, account: Account) -> AccountStatus:
        previous = account.status
        stale_before = _now() - 2 * self.settings.worker_timeout - timedelta(minutes=1)
        result = session.execute(
            update(Account)
            .where(
                Account.id == account.id,
                or_(Account.status != AccountStatus.SYNCING, Account.updated_at < stale_before),
            )
            .values(status=AccountStatus.SYNCING, updated_at=_now())
            .execution_options(synchronize_session=False)
        )
        session.commit()
        if getattr(result, "rowcount", 0) != 1:
            raise SyncBusy(f"{account.name} is already being synchronised")
        session.refresh(account)
        return previous

    # ------------------------------------------------------------------ entry point

    def _preflight(
        self, session: Session, accounts: AccountService, account: Account, asked: dict[str, str]
    ) -> None:
        if not account.enabled or account.status is AccountStatus.DISABLED:
            raise SyncRefused(f"{account.name} is disabled")
        if getattr(self.sink, "uses_paperless", False):
            alert = settings_store.get_alert(session, PAPERLESS_ALERT)
            if alert and alert.get("kind") == ErrorKind.PAPERLESS_AUTH.value:
                # Section 10: every synchronisation waits until the token is fixed.
                raise SyncRefused(
                    "Paperless refused the API token: synchronisations are suspended "
                    "until `paperless check` succeeds"
                )
        missing = [f for f in accounts.ask_fields(account) if not asked.get(f)]
        if missing:
            raise SyncRefused(
                f"{account.name} has secrets requested at each connection "
                f"({', '.join(missing)}): manual synchronisation only"
            )

    def sync(
        self,
        account_name: str,
        *,
        trigger: RunTrigger = RunTrigger.MANUAL,
        dry_run: bool = False,
        interaction_handler: InteractionHandler | None = None,
        asked_secrets: dict[str, str] | None = None,
        diagnostic: bool = False,
        capture_http: bool = False,
        run_id: int | None = None,
    ) -> SyncReport:
        """Run one account. ``diagnostic`` (WM-60): a simulation with woob DEBUG
        logs and, with ``capture_http``, an HTTP capture; returned as a cleaned
        archive in the report. ``run_id``: a queued run created beforehand
        (the API answers with its id at once, EF-81)."""
        dry_run = dry_run or diagnostic
        with Session(self.engine, expire_on_commit=False) as session:
            accounts = AccountService(session, self.vault)
            account = accounts.get(account_name)
            self._preflight(session, accounts, account, asked_secrets or {})
            previous = self._acquire(session, account)
            run = _start_run(
                session,
                account,
                trigger,
                _run_mode(dry_run=dry_run, diagnostic=diagnostic),
                run_id,
                previous=previous,
                server=self.server,
            )
            report = SyncReport(run_id=run.id, status=RunStatus.RUNNING)
            log: list[str] = []
            asked_keys: set[str] = set()
            if interaction_handler is not None:
                interaction_handler = _remembering(
                    interaction_handler, asked_keys, session, account, run
                )
            try:
                self._run(
                    session,
                    accounts,
                    account,
                    report,
                    log,
                    dry_run=dry_run,
                    handler=interaction_handler,
                    asked=asked_secrets or {},
                    diagnostic=diagnostic,
                    capture_http=diagnostic and capture_http,
                )
            except ProviderError as error:
                error = _refused_answer(error, asked_keys)
                report.error = error
                report.status = RunStatus.FAILED
                account.consecutive_failures += 1
                accounts.set_status(
                    account,
                    status_after_error(error.kind, previous, account.consecutive_failures),
                    error.message or error.kind.value,
                )
                account.needs_review = error.kind is ErrorKind.CONFIG_REVIEW
                log.append(f"error: {error.kind.value}: {error.message}")
            except PaperlessError as error:
                # Global problem, not the account's: status unchanged, alert raised.
                report.error = ProviderError(error.kind, error.message)
                report.status = RunStatus.FAILED
                accounts.set_status(
                    account,
                    previous if previous is not AccountStatus.SYNCING else AccountStatus.NEW,
                    error.message,
                )
                settings_store.raise_alert(
                    session, PAPERLESS_ALERT, error.kind.value, error.message
                )
                log.append(f"error: {error.kind.value}: {error.message}")
            except Exception:
                report.status = RunStatus.FAILED
                accounts.set_status(
                    account,
                    previous if previous is not AccountStatus.SYNCING else AccountStatus.NEW,
                )
                log.append("error: unexpected failure in paperwoob (see the service logs)")
                logger.exception("synchronisation of account %s failed", account.id)
                raise
            else:
                failed = report.counters.get("failed", 0)
                report.status = RunStatus.PARTIAL if failed else RunStatus.SUCCEEDED
                account.consecutive_failures = 0
                accounts.set_status(account, AccountStatus.OK)
                if getattr(self.sink, "uses_paperless", False) and not dry_run:
                    settings_store.clear_alert(session, PAPERLESS_ALERT)
            finally:
                _close_run(session, account, run, report, log, dry_run=dry_run)
            if diagnostic:
                report.diagnostic_archive = self._diagnostic_archive(
                    session, account, report, run.log or ""
                )
        return report

    def _diagnostic_archive(
        self, session: Session, account: Account, report: SyncReport, run_log: str
    ) -> bytes | None:
        module = session.get(Module, account.module)
        error = report.error
        summary = {
            "account": account.name,
            "module": account.module,
            "module_version": module.installed_version if module else None,
            "woob": woob_core_version(),
            "status": report.status.value,
            "error": {"kind": error.kind.value, "message": error.message} if error else None,
            "counters": report.counters,
            "sandbox": report.sandbox,
        }
        try:
            return build_archive(
                summary=summary,
                run_log=run_log,
                worker_log=report.worker_log,
                files=report.diagnostic_files,
                secrets=(),
            )
        except ValueError:
            logger.warning("diagnostic archive of account %s too large", account.id)
            return None
        finally:
            report.diagnostic_files = {}
            report.worker_log = []

    # ------------------------------------------------------------------ steps

    def _run(
        self,
        session: Session,
        accounts: AccountService,
        account: Account,
        report: SyncReport,
        log: list[str],
        *,
        dry_run: bool,
        handler: InteractionHandler | None,
        asked: dict[str, str],
        diagnostic: bool = False,
        capture_http: bool = False,
    ) -> None:
        # WM-25: no module update while this run's worker uses the modules.
        hold = contextlib.ExitStack()
        try:
            modules_dir = hold.enter_context(
                modules_in_use(
                    self.settings, account.module, self.extra_module_dirs, session=session
                )
            )
        except ModuleNotInstalledError as exc:
            raise ProviderError(ErrorKind.MODULE_ERROR, str(exc)) from exc
        except ModuleTamperedError as exc:
            raise ProviderError(ErrorKind.MODULE_TAMPERED, str(exc)) from exc
        except ModulesBusyError as exc:
            raise ProviderError(ErrorKind.WORKER_FAILURE, str(exc)) from exc
        with hold:
            params = {**accounts.params(account), **asked}
            state = accounts.session_state(account)
            secrets = [v for v in (*params.values(), *_string_leaves(state)) if len(v) >= 6]
            # Diagnostic captures mask every value the account or its session holds.
            capture_secrets = (
                secret_variants([*params.values(), *_string_leaves(state)]) if diagnostic else []
            )
            counters = report.counters
            for key in (
                "subscriptions",
                "discovered",
                "known",
                "skipped",
                "unavailable",
                "uploaded",
                "imported",
                "duplicates",
                "pending",
                "failed",
            ):
                counters[key] = 0
            # Prepare the sink first: no website login if Paperless is unusable.
            log.extend(f"warning: {w}" for w in self.sink.begin(session, account, dry_run=dry_run))

            transit_dir = Path(tempfile.mkdtemp(prefix="pw-transit-", dir=self.options.tmp_root))
            worker = WorkerSession(
                replace(self.options, diagnostic=True, capture_http=capture_http)
                if diagnostic
                else self.options,
                modules_dir=modules_dir,
                label=f"account {account.id}",
                secrets=secrets,
                interaction_handler=handler,
            )
            try:
                worker.start()
                report.sandbox = worker.sandbox.model_dump() if worker.sandbox else {}
                worker.open(
                    account.module,
                    backend_name(account),
                    params,
                    state,
                    interactive=handler is not None,
                )
                del params, state
                first_import = account.last_run_at is None
                for remote in worker.list_subscriptions():
                    sub = self._upsert_subscription(session, account, remote)
                    counters["subscriptions"] += 1
                    if not sub.enabled:
                        continue
                    types = set(sub.doc_types or account.doc_types or []) or None
                    for doc in worker.list_documents(remote.id, types):
                        self._handle_document(
                            session,
                            worker,
                            account=account,
                            sub=sub,
                            doc=doc,
                            report=report,
                            transit_dir=transit_dir,
                            dry_run=dry_run,
                            first_import=first_import,
                            types=types,
                        )
                    session.commit()
                # Saved in dry runs too: a 2FA completed during a simulation is not lost.
                accounts.save_session_state(account, worker.close())
            finally:
                if not diagnostic:
                    log.extend(worker.log_lines)
                worker.stop()
                shutil.rmtree(transit_dir, ignore_errors=True)
                if diagnostic:
                    # Cleaned here, while the secrets are known; DEBUG lines stay out
                    # of the run log stored in the database.
                    report.worker_log = [
                        clean_text(line, capture_secrets) for line in worker.log_lines
                    ]
                    report.diagnostic_files = {
                        name: clean_har(data, capture_secrets) if name.endswith(".har") else b""
                        for name, data in worker.diagnostic_files.items()
                    }
                    log.append(f"diagnostic: {len(report.worker_log)} worker log lines captured")
        if not dry_run:
            # Follow Paperless consumption once the website session is closed.
            for key, value in self.sink.finish(session, account).items():
                counters[key] = counters.get(key, 0) + value

    def _upsert_subscription(
        self, session: Session, account: Account, remote: RemoteSubscription
    ) -> Subscription:
        sub = session.scalar(
            select(Subscription).where(
                Subscription.account_id == account.id, Subscription.remote_id == remote.id
            )
        )
        if sub is None:
            sub = Subscription(account_id=account.id, remote_id=remote.id, label=remote.label)
            session.add(sub)
        sub.label = remote.label or remote.id
        sub.subscriber = remote.subscriber
        sub.is_fake = remote.is_fake
        sub.validity_date = remote.validity
        sub.renew_date = remote.renew_date
        session.flush()
        return sub

    def _initially_skipped(self, account: Account, doc: RemoteDocument) -> bool:
        """EF-33: what the first import leaves aside."""
        mode = account.initial_import_mode
        if mode is InitialImportMode.NEW_ONLY:
            return True
        if mode is InitialImportMode.SINCE and account.initial_import_since and doc.date:
            return doc.date < account.initial_import_since
        return False

    def _handle_document(
        self,
        session: Session,
        worker: WorkerSession,
        *,
        account: Account,
        sub: Subscription,
        doc: RemoteDocument,
        report: SyncReport,
        transit_dir: Path,
        dry_run: bool,
        first_import: bool,
        types: set[str] | None,
    ) -> None:
        counters = report.counters
        row = session.scalar(
            select(Document).where(
                Document.account_id == account.id,
                Document.subscription_id == sub.id,
                Document.remote_id == doc.id,
            )
        )
        if row is None:
            # In a dry run, nothing is recorded: the row stays transient.
            row = Document(
                account_id=account.id,
                subscription_id=sub.id,
                remote_id=doc.id,
                label=doc.label or doc.id,
                doc_date=doc.date,
                doc_type=doc.type,
                format=doc.format,
                status=DocumentStatus.DISCOVERED,
                attempts=0,
            )
            if not dry_run:
                session.add(row)
            counters["discovered"] += 1
            if first_import and self._initially_skipped(account, doc):
                row.status = DocumentStatus.SKIPPED
        if row.status in FINAL_STATUSES:
            counters["known"] += 1
            return
        if row.status is DocumentStatus.UPLOADED:
            # Already sent; its Paperless task is followed by the sink (EF-40).
            return
        if types and doc.type not in types:
            row.status = DocumentStatus.SKIPPED
            counters["skipped"] += 1
            return
        if not doc.has_file:
            row.status = DocumentStatus.UNAVAILABLE
            counters["unavailable"] += 1
            return
        if dry_run:
            report.planned.append(
                PlannedDocument(
                    subscription=sub.label,
                    label=doc.label,
                    date=doc.date.isoformat() if doc.date else None,
                    type=doc.type,
                    details=self.sink.describe(DeliveryTarget(account, sub, doc)),
                )
            )
            return
        self._fetch(
            session,
            worker,
            account=account,
            sub=sub,
            doc=doc,
            row=row,
            report=report,
            transit_dir=transit_dir,
        )

    def _fetch(
        self,
        session: Session,
        worker: WorkerSession,
        *,
        account: Account,
        sub: Subscription,
        doc: RemoteDocument,
        row: Document,
        report: SyncReport,
        transit_dir: Path,
    ) -> None:
        counters = report.counters
        transit = None
        try:
            transit = worker.download(
                sub.remote_id, doc.id, prefer_pdf=account.prefer_pdf, transit_dir=transit_dir
            )
            row.sha256 = transit.sha256
            row.format = transit.format
            row.status = DocumentStatus.DOWNLOADED
            delivery = self.sink.deliver(transit, DeliveryTarget(account, sub, doc))
        except ProviderError as error:
            if error.kind in _SESSION_ERRORS:
                raise
            self._document_failed(row, error.kind, error.message)
            counters["failed"] += 1
            return
        except PaperlessRejected as error:
            # EF-43: refused by Paperless (format, validation): retried only manually.
            self._document_failed(row, error.kind, error.message, permanent=True)
            counters["failed"] += 1
            return
        except PaperlessError as error:
            # Paperless itself is unavailable: not this document's fault (no attempt
            # counted); it is downloaded again at the next run (criterion 10).
            row.status = DocumentStatus.FAILED_TRANSIENT
            row.error_kind = error.kind
            row.error_message = error.message
            raise
        except OSError as error:
            self._document_failed(row, ErrorKind.MODULE_ERROR, f"delivery failed: {error.strerror}")
            counters["failed"] += 1
            return
        finally:
            # EF-37: transit files never outlive their processing.
            if transit is not None:
                transit.path.unlink(missing_ok=True)
        row.status = delivery.status
        row.error_kind = None
        row.error_message = None
        row.paperless_task_id = delivery.paperless_task_id
        if delivery.paperless_document_id is not None:
            row.paperless_document_id = delivery.paperless_document_id
        if delivery.status is DocumentStatus.UPLOADED:
            counters["uploaded"] += 1
        else:
            row.imported_at = _now()
            key = (
                "duplicates" if delivery.status is DocumentStatus.IMPORTED_DUPLICATE else "imported"
            )
            counters[key] += 1
        session.commit()

    @staticmethod
    def _document_failed(
        row: Document, kind: ErrorKind, message: str, *, permanent: bool = False
    ) -> None:
        # Only failures of this very document count (not session-level ones).
        row.attempts = (row.attempts or 0) + 1
        row.error_kind = kind
        row.error_message = message[:2000] if message else kind.value
        row.status = (
            DocumentStatus.FAILED_PERMANENT
            if permanent or row.attempts >= MAX_ATTEMPTS
            else DocumentStatus.FAILED_TRANSIENT
        )
