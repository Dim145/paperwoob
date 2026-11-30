"""Main-process side of a worker session (spec 3.4).

The worker runs third-party module code: everything it sends back is
untrusted. Replies are validated against strict models, files are only
accepted from the worker's private directory (no symlink, regular file, size
bound), hashed by the main process itself, and the process group is killed
when the deadline expires.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import shutil
import signal
import stat

# Workers are started with a fixed argv, without a shell.
import subprocess  # nosec B404  # nosemgrep
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Final, TypeVar
from urllib.parse import urlsplit

from pydantic import BaseModel

from paperwoob.enums import ErrorKind
from paperwoob.logging_setup import redact
from paperwoob.providers.base import (
    CheckResult,
    ModuleInfo,
    ProviderError,
    Question,
    RemoteDocument,
    RemoteSubscription,
)
from paperwoob.worker.protocol import (
    DIAGNOSTIC_DIR,
    Answer,
    Cancel,
    CheckCredentials,
    Checked,
    Close,
    Closed,
    Describe,
    Described,
    Documents,
    Download,
    Downloaded,
    Error,
    Interaction,
    ListDocuments,
    ListSubscriptions,
    Open,
    Opened,
    ProtocolError,
    Ready,
    SandboxReport,
    Setup,
    Subscriptions,
    Validate,
    Validated,
    read_reply,
    write_frame,
)

logger = logging.getLogger("paperwoob.worker")

#: Largest document accepted from a worker.
MAX_DOCUMENT_SIZE: Final = 100 * 1024 * 1024
#: Bounded memory for the captured stderr of one worker.
_MAX_STDERR_LINES: Final = 2000
_MAX_DIAGNOSTIC_LINES: Final = 10_000
#: Bounded capture read back from a diagnostic worker (main process memory).
MAX_DIAGNOSTIC_FILES: Final = 16
MAX_DIAGNOSTIC_BYTES: Final = 24 * 1024 * 1024
_MAX_LINE: Final = 4000
#: Time left to a worker after an answer, whatever it had before the question.
_MIN_TIME_AFTER_ANSWER: Final = 120.0
#: Questions accepted within one request; a worker asking more is killed.
MAX_INTERACTIONS_PER_REQUEST: Final = 10
#: Error kinds a worker may report. The others (tampered module, untrusted
#: repository, Paperless errors...) are decided by the main process only: a
#: hostile worker must not be able to raise them.
WORKER_ERROR_KINDS: Final = frozenset(
    {
        ErrorKind.INVALID_CREDENTIALS,
        ErrorKind.ACTION_NEEDED,
        ErrorKind.INTERACTION_REQUIRED,
        ErrorKind.CAPTCHA,
        ErrorKind.SITE_UNAVAILABLE,
        ErrorKind.MODULE_ERROR,
        ErrorKind.WORKER_FAILURE,
        ErrorKind.CONFIG_REVIEW,
    }
)
#: Standard ports, plus DNS over TCP (truncated answers).
DEFAULT_CONNECT_PORTS: Final = frozenset({53, 80, 443})
_PROXY_VARIABLES: Final = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
)

InteractionHandler = Callable[[Question], dict[str, str] | None]
R = TypeVar("R", bound=BaseModel)


@dataclass(frozen=True, slots=True)
class WorkerOptions:
    timeout: timedelta
    memory_limit: int
    sandbox: str  # auto | required | off
    timezone: str = "UTC"
    log_level: str = "INFO"
    tmp_root: Path = field(default_factory=lambda: Path(tempfile.gettempdir()))
    max_file_size: int = MAX_DOCUMENT_SIZE
    #: Diagnostic mode (WM-60): see :attr:`WorkerSession.diagnostic_files`.
    diagnostic: bool = False
    #: Explicit option of a diagnostic run: woob records the HTTP exchanges.
    capture_http: bool = False


@dataclass(frozen=True, slots=True)
class TransitFile:
    """A downloaded document, copied into the main process's own transit area."""

    path: Path
    sha256: str
    size: int
    format: str
    converted_to_pdf: bool


class WorkerRegistry:
    """Live workers, so that shutdown can stop them and the reaper can skip them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._processes: dict[int, subprocess.Popen[bytes]] = {}

    def add(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._processes[process.pid] = process

    def remove(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._processes.pop(process.pid, None)

    def pids(self) -> set[int]:
        with self._lock:
            return set(self._processes)

    def terminate_all(self) -> int:
        with self._lock:
            processes = list(self._processes.values())
        for process in processes:
            _kill_group(process)
        return len(processes)


registry = WorkerRegistry()


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        process.kill()


def collect_files(root: Path, suffix: str = "") -> dict[str, bytes]:
    """Regular files below ``root`` named ``*suffix``, written by an untrusted
    worker (bounded).

    Links are never followed; the caller makes sure the writer has exited.
    """
    files: dict[str, bytes] = {}
    total = 0
    if root.is_symlink() or not root.is_dir():
        return files
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(current) / d).is_symlink())
        for name in sorted(n for n in names if n.endswith(suffix)):
            if len(files) >= MAX_DIAGNOSTIC_FILES:
                return files
            path = Path(current) / name
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:
                continue
            with os.fdopen(fd, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    continue
                data = handle.read(MAX_DIAGNOSTIC_BYTES - total + 1)
            if total + len(data) > MAX_DIAGNOSTIC_BYTES:
                return files
            total += len(data)
            files[path.relative_to(root).as_posix()] = data
    return files


def _app_dir() -> str:
    """Directory containing the ``paperwoob`` package (``/app`` in the image)."""
    return str(Path(__file__).resolve().parents[2])


def proxy_ports(environ: dict[str, str] | os._Environ[str]) -> set[int]:
    ports: set[int] = set()
    for name in _PROXY_VARIABLES:
        value = environ.get(name, "")
        if name.lower() in {"no_proxy"} or not value:
            continue
        try:
            parts = urlsplit(value if "://" in value else f"http://{value}")
            ports.add(parts.port or (443 if parts.scheme == "https" else 80))
        except ValueError:
            continue
    return ports


def _compat_dir() -> str:
    """Shims for woob modules (e.g. a minimal ``jose``); workers only."""
    return str(Path(__file__).resolve().parents[1] / "compat")


def worker_environment(private_dir: Path, timezone: str) -> dict[str, str]:
    """Explicit, minimal environment: no PAPERWOOB_* variable, no secret (ES-11)."""
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH": os.pathsep.join((_app_dir(), _compat_dir())),
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",
        "HOME": str(private_dir),
        "TMPDIR": str(private_dir),
        "XDG_CACHE_HOME": str(private_dir / ".cache"),
        "XDG_CONFIG_HOME": str(private_dir / ".config"),
        "XDG_DATA_HOME": str(private_dir / ".local" / "share"),
        "XDG_STATE_HOME": str(private_dir / ".local" / "state"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": timezone,
    }
    # ES-51: outbound proxies apply to the websites too.
    for name in _PROXY_VARIABLES:
        if name in os.environ:
            env[name] = os.environ[name]
    return env


class WorkerSession:
    """One worker process = one connection to a site."""

    #: Command starting a worker (overridden by protocol tests only).
    command: tuple[str, ...] = ("-m", "paperwoob.worker")

    def __init__(
        self,
        options: WorkerOptions,
        *,
        modules_dir: Path | None,
        label: str,
        secrets: Iterable[str] = (),
        interaction_handler: InteractionHandler | None = None,
    ) -> None:
        self.options = options
        self.modules_dir = modules_dir
        self.label = label
        self._secrets = [s for s in secrets if s and len(s) >= 4]
        self._handler = interaction_handler
        self._stderr: deque[str] = deque(
            maxlen=_MAX_DIAGNOSTIC_LINES if options.diagnostic else _MAX_STDERR_LINES
        )
        #: Diagnostic mode: files captured by the worker, read once it has exited.
        self.diagnostic_files: dict[str, bytes] = {}
        self._process: subprocess.Popen[bytes] | None = None
        self._private_dir: Path | None = None
        self._dir_fd: int | None = None
        self._timer: threading.Timer | None = None
        self._deadline = 0.0
        self._expired = threading.Event()
        self._stderr_thread: threading.Thread | None = None
        self.sandbox: SandboxReport | None = None

    # ------------------------------------------------------------------ lifecycle

    def __enter__(self) -> WorkerSession:
        try:
            self.start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def start(self) -> SandboxReport:
        tmp_root = self.options.tmp_root
        self._private_dir = Path(tempfile.mkdtemp(prefix="pw-worker-", dir=tmp_root))
        self._private_dir.chmod(0o700)
        self._dir_fd = os.open(self._private_dir, os.O_RDONLY | os.O_DIRECTORY)
        # The command line is public in /proc: it carries no secret.
        # Fixed argv, no shell, minimal environment.
        self._process = subprocess.Popen(  # noqa: S603  # nosec B603
            [sys.executable, *self.command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self._private_dir,
            env=worker_environment(self._private_dir, self.options.timezone),
            close_fds=True,
            start_new_session=True,
        )
        registry.add(self._process)
        self._stderr_thread = threading.Thread(
            target=self._pump_stderr, name=f"worker-stderr-{self._process.pid}", daemon=True
        )
        self._stderr_thread.start()
        self._arm(self.options.timeout.total_seconds())

        seconds = max(int(self.options.timeout.total_seconds()), 10)
        ports = sorted(DEFAULT_CONNECT_PORTS | proxy_ports(os.environ))
        ready = self._request(
            Setup(
                modules_dir=str(self.modules_dir) if self.modules_dir else None,
                memory_limit=self.options.memory_limit,
                cpu_seconds=seconds,
                max_file_size=self.options.max_file_size,
                sandbox=self.options.sandbox,  # type: ignore[arg-type]
                connect_ports=ports,
                log_level=self.options.log_level,  # type: ignore[arg-type]
                diagnostic=self.options.diagnostic,
                capture_http=self.options.diagnostic and self.options.capture_http,
            ),
            Ready,
        )
        self.sandbox = ready.sandbox
        return ready.sandbox

    def stop(self) -> None:
        """Kill the worker if still alive, reap it and remove its directory."""
        if self._timer is not None:
            self._timer.cancel()
        process = self._process
        if process is not None:
            # Closing stdin asks a healthy worker to exit (end of stream).
            with contextlib.suppress(OSError):
                if process.stdin:
                    process.stdin.close()
            if process.poll() is None:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _kill_group(process)
                    process.wait(timeout=5)
            # Leftover descendants of the worker, if any.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            if self._stderr_thread is not None:
                self._stderr_thread.join(timeout=2)
            for stream in (process.stdout, process.stderr):
                with contextlib.suppress(OSError):
                    if stream:
                        stream.close()
            registry.remove(process)
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None
        if self._private_dir is not None:
            if self.options.diagnostic and self.options.capture_http and process is not None:
                # The worker and its descendants are dead: nothing changes any more.
                self.diagnostic_files = collect_files(
                    self._private_dir / DIAGNOSTIC_DIR, suffix=".har"
                )
            shutil.rmtree(self._private_dir, ignore_errors=True)
            self._private_dir = None

    def _arm(self, seconds: float) -> None:
        self._deadline = time.monotonic() + seconds
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self) -> None:
        self._expired.set()
        if self._process is not None:
            logger.warning("[%s] worker exceeded its time limit, killing it", self.label)
            _kill_group(self._process)

    def _pump_stderr(self) -> None:
        stream = self._process.stderr if self._process else None
        if stream is None:
            return
        with contextlib.suppress(ValueError, OSError):  # stream closed during shutdown
            # Bounded reads: a worker cannot make the main process hold a huge line.
            for raw in iter(lambda: stream.readline(_MAX_LINE), b""):
                line = raw.decode("utf-8", "replace").rstrip("\r\n")[:_MAX_LINE]
                line = redact(line, self._secrets)
                self._stderr.append(line)
                if not self.options.diagnostic:
                    # Diagnostic logs (HTTP details) only go to the archive.
                    logger.info("[%s] %s", self.label, line)

    @property
    def log_lines(self) -> list[str]:
        """Masked stderr of the worker (ES-06), for the run log."""
        return list(self._stderr)

    # ------------------------------------------------------------------ protocol

    def _failure(self, reason: str) -> ProviderError:
        if self._expired.is_set():
            return ProviderError(ErrorKind.WORKER_FAILURE, "the worker exceeded its time limit")
        code = self._process.poll() if self._process else None
        detail = f" (exit code {code})" if code is not None else ""
        return ProviderError(ErrorKind.WORKER_FAILURE, f"{reason}{detail}")

    def _request(self, request: BaseModel, expected: type[R]) -> R:
        process = self._process
        if process is None or process.stdin is None or process.stdout is None:
            raise ProviderError(ErrorKind.WORKER_FAILURE, "worker not started")
        interactions = 0
        try:
            write_frame(process.stdin, request)
            while True:
                reply = read_reply(process.stdout)
                if isinstance(reply, Interaction):
                    interactions += 1
                    if interactions > MAX_INTERACTIONS_PER_REQUEST:
                        raise ProtocolError("invalid reply: too many interactions")
                    write_frame(process.stdin, self._answer(reply.question))
                    continue
                if isinstance(reply, Error):
                    kind = (
                        reply.kind if reply.kind in WORKER_ERROR_KINDS else ErrorKind.MODULE_ERROR
                    )
                    raise ProviderError(
                        kind,
                        reply.message,
                        exception=reply.exception,
                        traceback=reply.traceback,
                        bad_fields=reply.bad_fields,
                    )
                if isinstance(reply, expected):
                    return reply
                raise ProtocolError(f"unexpected reply {reply.type}")
        except (ProtocolError, OSError) as exc:
            if isinstance(exc, ProtocolError) and "invalid reply" in str(exc):
                _kill_group(process)
                raise self._failure(str(exc)) from None
            raise self._failure("the worker stopped unexpectedly") from None

    def _answer(self, question: Question) -> Answer | Cancel:
        if self._handler is None:
            return Cancel()
        # Time spent waiting for a human does not count against the worker's
        # time limit (EF-52 lets a question wait ten minutes).
        if self._timer is not None:
            self._timer.cancel()
        if self._expired.is_set():
            return Cancel()
        remaining = self._deadline - time.monotonic()
        try:
            answers = self._handler(question)
        finally:
            if not self._expired.is_set():
                self._arm(max(remaining, _MIN_TIME_AFTER_ANSWER))
        if answers is None:
            return Cancel()
        expected = {f.key for f in question.fields}
        values = {k: v for k, v in answers.items() if k in expected}
        self._secrets.extend(v for v in values.values() if len(v) >= 4)
        return Answer(values=values)

    # ------------------------------------------------------------------ operations

    def describe(self, module: str) -> ModuleInfo:
        return self._request(Describe(module=module), Described).module

    def validate(self, module: str, params: dict[str, str]) -> list[str]:
        return list(self._request(Validate(module=module, params=params), Validated).bad_fields)

    def open(
        self,
        module: str,
        backend_name: str,
        params: dict[str, str],
        session_state: dict[str, Any],
        *,
        interactive: bool,
    ) -> ModuleInfo:
        request = Open(
            module=module,
            backend_name=backend_name,
            params=params,
            session_state=session_state,
            interactive=interactive,
        )
        return self._request(request, Opened).module

    def check_credentials(self) -> CheckResult:
        return self._request(CheckCredentials(), Checked).result

    def list_subscriptions(self) -> list[RemoteSubscription]:
        return list(self._request(ListSubscriptions(), Subscriptions).items)

    def list_documents(self, subscription_id: str, types: set[str] | None) -> list[RemoteDocument]:
        request = ListDocuments(
            subscription_id=subscription_id, types=sorted(types) if types else None
        )
        items = self._request(request, Documents).items
        # A hostile worker could attribute documents to another subscription.
        return [d for d in items if d.subscription_id == subscription_id]

    def download(
        self, subscription_id: str, document_id: str, *, prefer_pdf: bool, transit_dir: Path
    ) -> TransitFile:
        reply = self._request(
            Download(
                subscription_id=subscription_id, document_id=document_id, prefer_pdf=prefer_pdf
            ),
            Downloaded,
        )
        return self._collect(
            reply.file.name, reply.file.format, reply.file.converted_to_pdf, transit_dir
        )

    def _collect(self, name: str, fmt: str, converted: bool, transit_dir: Path) -> TransitFile:
        """Copy a downloaded file out of the worker directory, safely."""
        if self._dir_fd is None:
            raise ProviderError(ErrorKind.WORKER_FAILURE, "worker directory is gone")
        # O_NONBLOCK: opening a FIFO planted by the worker must not block us.
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        try:
            source = os.open(name, flags, dir_fd=self._dir_fd)
        except OSError:
            raise ProviderError(ErrorKind.WORKER_FAILURE, "downloaded file is missing") from None
        target = transit_dir / f"{uuid.uuid4().hex}.{fmt}"
        digest = hashlib.sha256()
        size = 0
        try:
            info = os.fstat(source)
            if not stat.S_ISREG(info.st_mode) or info.st_size > self.options.max_file_size:
                raise ProviderError(ErrorKind.MODULE_ERROR, "downloaded file rejected")
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(source, "rb", closefd=False) as src, os.fdopen(out, "wb") as dst:
                while chunk := src.read(1024 * 1024):
                    size += len(chunk)
                    if size > self.options.max_file_size:
                        raise ProviderError(ErrorKind.MODULE_ERROR, "downloaded file too large")
                    digest.update(chunk)
                    dst.write(chunk)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        finally:
            os.close(source)
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=self._dir_fd)
        return TransitFile(
            path=target,
            sha256=digest.hexdigest(),
            size=size,
            format=fmt,
            converted_to_pdf=converted,
        )

    def close(self) -> dict[str, Any]:
        """Close the site session and return the updated woob state (WM-51)."""
        return dict(self._request(Close(), Closed).session_state)
