"""Worker side of the protocol (spec 3.4, ES-10 to ES-14).

Order of operations matters:

1. take the protocol over from stdin/stdout, then point fd 0 at ``/dev/null``
   and fd 1 at stderr, so that a module reading stdin or printing to stdout
   cannot corrupt (or forge) frames by accident;
2. read the non-secret ``setup`` frame;
3. confine: resource limits, non-dumpable, Landlock (filesystem, TCP ports,
   signals) — before reading any secret and before importing woob;
4. only then serve requests, secrets included.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import IO, Any, Final

from paperwoob.enums import ErrorKind
from paperwoob.sandbox import landlock
from paperwoob.sandbox.limits import Limits, apply_limits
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
    read_request,
    write_frame,
)

#: Maximum number of questions within one operation (OTP retries...).
MAX_INTERACTIONS: Final = 5

#: Read-only paths every worker needs, besides the Python installation.
_SYSTEM_READ_ONLY: Final = (
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/group",
    "/etc/mime.types",
    "/etc/services",
    "/etc/protocols",
    "/dev/urandom",
    "/dev/random",
)


def _take_over_stdio() -> tuple[IO[bytes], IO[bytes]]:
    proto_in = os.fdopen(os.dup(0), "rb", buffering=0)
    proto_out = os.fdopen(os.dup(1), "wb")
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    os.dup2(2, 1)
    sys.stdin = open(os.devnull, encoding="utf-8")  # noqa: SIM115, PTH123
    sys.stdout = sys.stderr
    return proto_in, proto_out


def _policy(setup: Setup, work_dir: Path) -> landlock.Policy:
    app_dir = Path(__file__).resolve().parents[2]  # directory containing ``paperwoob``
    read_only = {
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.exec_prefix),
        app_dir,
        *(Path(p) for p in _SYSTEM_READ_ONLY),
    }
    # The interpreter of a virtualenv may live outside every prefix.
    read_only.add(Path(sys.executable).resolve().parent)
    if setup.modules_dir:
        read_only.add(Path(setup.modules_dir))
    return landlock.Policy(
        read_only=tuple(sorted(read_only)),
        read_write_dirs=(work_dir,),
        read_write_files=(Path(os.devnull),),
        connect_ports=frozenset(setup.connect_ports) if setup.connect_ports else None,
    )


def confine(setup: Setup, work_dir: Path) -> SandboxReport:
    """Apply limits and Landlock. Raises if the sandbox is required but missing."""
    limits = apply_limits(
        Limits(
            memory_bytes=setup.memory_limit,
            cpu_seconds=setup.cpu_seconds,
            max_file_bytes=setup.max_file_size,
        )
    )
    status = landlock.Status(abi=0)
    if setup.sandbox != "off":
        status = landlock.restrict_self(_policy(setup, work_dir))
    if setup.sandbox == "required" and not status.applied:
        raise landlock.LandlockError(0, "Landlock is required but not available on this kernel")
    return SandboxReport(
        landlock_abi=status.abi,
        filesystem=status.filesystem,
        network=status.network,
        scoped=status.scoped,
        non_dumpable=limits.non_dumpable,
        core_dumps_disabled=limits.core_dumps_disabled,
        memory_limited=limits.memory,
    )


def _configure_logging(level: str, *, diagnostic: bool = False) -> None:
    from paperwoob.logging_setup import RedactingFormatter  # noqa: PLC0415

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel("DEBUG" if diagnostic else level)
    if level == "DEBUG" and not diagnostic:
        # woob's DEBUG output is only allowed in diagnostic mode (WM-60).
        logging.getLogger("woob").setLevel(logging.INFO)


def _enable_capture(work_dir: Path) -> None:
    """Diagnostic mode: woob saves every exchange of its browsers as HAR files.

    Verified in woob 3.7: ``Module.create_browser`` passes
    ``responses_dirname=<settings['responses_dirname']>/<backend name>`` when
    the global logger setting is set, and the browser writes ``bundle.har``.
    The directory is inside the private work directory of this worker.
    """
    from woob.tools import log as woob_log  # noqa: PLC0415

    target = work_dir / DIAGNOSTIC_DIR
    target.mkdir(mode=0o700, exist_ok=True)
    woob_log.settings["responses_dirname"] = str(target)


def _error(exc: BaseException) -> Error:
    from paperwoob.providers.base import ProviderError  # noqa: PLC0415

    if isinstance(exc, ProviderError):
        return Error(
            kind=exc.kind,
            message=exc.message[:4000],
            exception=exc.exception[:64],
            traceback=[line[:4000] for line in exc.traceback[:200]] if exc.traceback else None,
            bad_fields=[f[:255] for f in exc.bad_fields[:500]] if exc.bad_fields else None,
        )
    return Error(
        kind=ErrorKind.WORKER_FAILURE, message=type(exc).__name__, exception=type(exc).__name__
    )


class _Server:
    def __init__(self, proto_in: IO[bytes], proto_out: IO[bytes], setup: Setup, work_dir: Path):
        self.proto_in = proto_in
        self.proto_out = proto_out
        self.setup = setup
        self.work_dir = work_dir
        self._provider: Any = None

    def provider(self) -> Any:
        if self._provider is None:
            from paperwoob.providers.woob_provider import WoobProvider  # noqa: PLC0415

            if not self.setup.modules_dir:
                from paperwoob.providers.base import ProviderError  # noqa: PLC0415

                raise ProviderError(ErrorKind.MODULE_ERROR, "no modules directory")
            self._provider = WoobProvider(Path(self.setup.modules_dir))
        return self._provider

    def _interactive(self, operation: Any) -> Any:
        """Run ``operation``, relaying questions to the main process (EF-51)."""
        from paperwoob.providers.base import InteractionRequired, ProviderError  # noqa: PLC0415

        for _ in range(MAX_INTERACTIONS + 1):
            try:
                return operation()
            except InteractionRequired as needed:
                write_frame(self.proto_out, Interaction(question=needed.question))
                reply = read_request(self.proto_in)
                if isinstance(reply, Answer):
                    self.provider().submit_interaction(reply.values)
                    continue
                if isinstance(reply, Cancel):
                    raise ProviderError(ErrorKind.INTERACTION_REQUIRED, "cancelled") from None
                raise ProtocolError("expected an answer") from None
        raise ProviderError(ErrorKind.INTERACTION_REQUIRED, "too many interactions")

    def handle(self, request: Any) -> Any:  # noqa: PLR0911 - one branch per request type
        if isinstance(request, Describe):
            return Described(module=self.provider().describe_config(request.module))
        if isinstance(request, Validate):
            bad = self.provider().validate(request.module, request.params)
            return Validated(bad_fields=bad)
        if isinstance(request, Open):
            info = self.provider().open(
                request.module,
                request.backend_name,
                request.params,
                request.session_state,
                interactive=request.interactive,
            )
            return Opened(module=info)
        if isinstance(request, CheckCredentials):
            return Checked(result=self._interactive(self.provider().check_credentials))
        if isinstance(request, ListSubscriptions):
            return Subscriptions(items=self._interactive(self.provider().list_subscriptions))
        if isinstance(request, ListDocuments):
            types = set(request.types) if request.types else None
            return Documents(
                items=self._interactive(
                    lambda: list(self.provider().list_documents(request.subscription_id, types))
                )
            )
        if isinstance(request, Download):
            return Downloaded(
                file=self._interactive(
                    lambda: self.provider().download(
                        request.subscription_id,
                        request.document_id,
                        request.prefer_pdf,
                        self.work_dir,
                    )
                )
            )
        raise ProtocolError(f"unexpected request {getattr(request, 'type', '?')}")

    def serve(self) -> int:
        while True:
            try:
                request = read_request(self.proto_in)
            except ProtocolError:
                return 0  # main process went away: nothing else to do
            if isinstance(request, Close):
                state: dict[str, Any] = {}
                try:
                    if self._provider is not None:
                        state = self._provider.close()
                except Exception as exc:  # noqa: BLE001
                    write_frame(self.proto_out, _error(exc))
                    return 1
                write_frame(self.proto_out, Closed(session_state=state))
                return 0
            try:
                reply = self.handle(request)
            except ProtocolError:
                return 1
            except Exception as exc:  # noqa: BLE001 - reported to the main process
                reply = _error(exc)
            write_frame(self.proto_out, reply)


def main() -> int:
    proto_in, proto_out = _take_over_stdio()
    try:
        setup = read_request(proto_in)
    except ProtocolError:
        return 2
    if not isinstance(setup, Setup):
        return 2
    work_dir = Path.cwd()
    try:
        report = confine(setup, work_dir)
    except OSError as exc:
        write_frame(proto_out, Error(kind=ErrorKind.WORKER_FAILURE, message=str(exc)[:4000]))
        return 3
    _configure_logging(setup.log_level, diagnostic=setup.diagnostic)
    if setup.diagnostic and setup.capture_http:
        _enable_capture(work_dir)
    from paperwoob.compat import metadata as compat_metadata  # noqa: PLC0415

    compat_metadata.install()  # shims such as the minimal ``jose`` (worker only)
    write_frame(proto_out, Ready(sandbox=report, python=sys.version.split()[0]))
    return _Server(proto_in, proto_out, setup, work_dir).serve()
