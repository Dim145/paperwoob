"""Integrity of installed modules (WM-26) and the locks protecting them.

Every installed module has a manifest (SHA-256 of every file, recorded at
installation). Before a worker loads code from the installed modules
directory, the whole directory is compared with the manifests: a changed,
added or removed file, or an unexpected entry (another directory, a
``woob_modules/__init__.py``…), refuses the worker and marks the module
``tampered`` (spec section 10: ``module_tampered``). The whole directory is
checked because a worker can import any module in it.

A tampered module stays refused until it is restored, reinstalled or
removed, even if its files come back. The check reads the files the worker
will read a moment later; it detects accidental or opportunistic changes, not
an attacker racing it with write access to ``/data``.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import audit, settings_store
from paperwoob.config import Settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.models import Account, Module, ModuleEvent
from paperwoob.enums import AccountStatus, ErrorKind, ModuleEventKind, ModuleStatus
from paperwoob.module_paths import (
    ModuleNotInstalledError,
    installed_modules_dir,
    resolve_module_dir,
)
from paperwoob.storage import WoobPaths

#: Alert raised while installed modules are altered (WM-26).
TAMPERED_ALERT: Final = "woob_modules"
#: How long a worker start waits for a module swap in progress.
SWAP_WAIT_SECONDS: Final = 30.0
#: How long an update waits for the workers using the modules (WM-25).
UPDATE_WAIT_SECONDS: Final = 5.0
_MAX_LISTED: Final = 20


class UnexpectedFileError(ValueError):
    """A link or special file where only regular files are expected."""


class ModuleTamperedError(Exception):
    """Installed module files differ from their manifest: no worker may use them."""


class ModulesBusyError(Exception):
    """A module installation is swapping files right now."""


def integrity_manifest(module_dir: Path) -> dict[str, str]:
    """``{relative path: sha256}`` of every file below ``module_dir``.

    Nothing is excluded: a ``__pycache__`` appearing later must be detected,
    since Python may load bytecode without looking at the source.
    """
    manifest: dict[str, str] = {}
    for root, dirs, files in os.walk(module_dir, followlinks=False):
        dirs.sort()
        for dirname in dirs:
            if (Path(root) / dirname).is_symlink():
                raise UnexpectedFileError(f"unexpected link: {dirname}")
        for filename in sorted(files):
            path = Path(root) / filename
            if path.is_symlink() or not path.is_file():
                raise UnexpectedFileError(f"unexpected file type: {filename}")
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            manifest[path.relative_to(module_dir).as_posix()] = digest.hexdigest()
    return manifest


# --------------------------------------------------------------------------- locks


@contextlib.contextmanager
def _flock(path: Path, operation: int, *, wait: float, busy: str) -> Iterator[None]:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, operation | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ModulesBusyError(busy) from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def staging_dir(paths: WoobPaths) -> Path:
    return paths.root / "staging"


@contextlib.contextmanager
def operation_lock(paths: WoobPaths) -> Iterator[Path]:
    """One installation, update, rollback or removal at a time (all processes)."""
    staging = staging_dir(paths)
    busy = "another module installation, update or removal is running"
    with _flock(staging / ".operation.lock", fcntl.LOCK_EX, wait=0, busy=busy):
        yield staging


@contextlib.contextmanager
def swap_lock(paths: WoobPaths, *, exclusive: bool) -> Iterator[None]:
    """Shared by checks and by workers for their whole run (WM-25); exclusive
    while module files are swapped and recorded.

    An update does not wait for a synchronisation to end: it gives up after
    a few seconds and says so (automatic updates retry at the next check).
    """
    if exclusive:
        operation, wait = fcntl.LOCK_EX, UPDATE_WAIT_SECONDS
        busy = "a synchronisation or another worker is using the modules: try again when it ends"
    else:
        operation, wait = fcntl.LOCK_SH, SWAP_WAIT_SECONDS
        busy = "woob modules are being changed, try again"
    with _flock(staging_dir(paths) / ".swap.lock", operation, wait=wait, busy=busy):
        yield


# --------------------------------------------------------------------------- checks


@dataclass(frozen=True, slots=True)
class Problem:
    module: str
    reason: str
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()

    def details(self) -> dict[str, object]:
        return {
            "reason": self.reason,
            "added": list(self.added[:_MAX_LISTED]),
            "removed": list(self.removed[:_MAX_LISTED]),
            "changed": list(self.changed[:_MAX_LISTED]),
        }


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    problems: tuple[Problem, ...]
    #: Entries of the modules directory that are not installed modules.
    unexpected: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems and not self.unexpected

    def summary(self) -> str:
        parts = [f"{p.module} ({p.reason})" for p in self.problems]
        if self.unexpected:
            parts.append(f"unexpected entries: {', '.join(self.unexpected[:_MAX_LISTED])}")
        return "installed woob modules were altered: " + "; ".join(parts)


def _compare(name: str, module: Module, directory: Path) -> Problem | None:
    if module.status is ModuleStatus.TAMPERED:
        return Problem(name, module.status_message or "altered files detected earlier")
    if directory.is_symlink() or not directory.is_dir():
        return Problem(name, "module directory missing")
    expected: dict[str, str] = dict(module.integrity_manifest or {})
    if not expected:
        return Problem(name, "no integrity manifest")
    try:
        actual = integrity_manifest(directory)
    except (UnexpectedFileError, OSError) as exc:
        return Problem(name, str(exc))
    if actual == expected:
        return None
    return Problem(
        name,
        "files differ from the signed version",
        added=tuple(sorted(set(actual) - set(expected))),
        removed=tuple(sorted(set(expected) - set(actual))),
        changed=tuple(
            sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
        ),
    )


def check_integrity(session: Session, settings: Settings) -> IntegrityReport:
    """Compare the installed modules directory with the recorded manifests."""
    modules_dir = installed_modules_dir(settings)
    # Fresh rows: another process may have just installed a new version.
    installed = {
        module.name: module
        for module in session.scalars(
            select(Module)
            .where(Module.installed_version.is_not(None))
            .execution_options(populate_existing=True)
        )
    }
    unexpected: list[str] = []
    if modules_dir.is_dir():
        unexpected = sorted(e.name for e in modules_dir.iterdir() if e.name not in installed)
    problems = [
        problem
        for name, module in sorted(installed.items())
        if (problem := _compare(name, module, modules_dir / name)) is not None
    ]
    return IntegrityReport(problems=tuple(problems), unexpected=tuple(unexpected))


_reported_unexpected: set[tuple[str, ...]] = set()


def record(session: Session, report: IntegrityReport, *, actor: str) -> None:
    """Mark tampered modules and their accounts (once per detection), raise the
    alert and audit (WM-26). Commits."""
    settings_store.raise_alert(
        session, TAMPERED_ALERT, ErrorKind.MODULE_TAMPERED.value, report.summary()
    )
    for problem in report.problems:
        module = session.get(Module, problem.module)
        if module is None or module.status is ModuleStatus.TAMPERED:
            continue
        module.status = ModuleStatus.TAMPERED
        module.status_message = problem.reason
        for account in session.scalars(select(Account).where(Account.module == problem.module)):
            if account.status is AccountStatus.DISABLED:
                continue
            account.status = AccountStatus.MODULE_TAMPERED
            account.status_message = (
                f"module {problem.module}: files differ from the signed version"
            )
        session.add(
            ModuleEvent(
                module=problem.module,
                event=ModuleEventKind.INTEGRITY_FAILURE,
                from_version=module.installed_version,
                actor=actor,
                details=problem.details(),
            )
        )
        audit.record(
            session,
            "module.integrity_failure",
            actor=actor,
            target=problem.module,
            details=problem.details(),
        )
    if report.unexpected and report.unexpected not in _reported_unexpected:
        _reported_unexpected.add(report.unexpected)
        audit.record(
            session,
            "module.unexpected_files",
            actor=actor,
            details={"entries": list(report.unexpected[:_MAX_LISTED])},
        )
    session.commit()


def verify_installed(session: Session, settings: Settings, *, actor: str) -> IntegrityReport:
    with swap_lock(WoobPaths.under(settings.data_dir), exclusive=False):
        report = check_integrity(session, settings)
    if not report.ok:
        record(session, report, actor=actor)
    elif settings_store.get_alert(session, TAMPERED_ALERT):
        settings_store.clear_alert(session, TAMPERED_ALERT)
        session.commit()
    return report


def verified_module_dir(
    settings: Settings,
    module: str,
    extra: tuple[Path, ...] | list[Path] = (),
    *,
    session: Session | None = None,
    actor: str = "worker-start",
) -> Path:
    """:func:`resolve_module_dir`, refusing altered installed modules.

    Local unsigned directories (development only) carry no manifest and are
    not checked.
    """
    installed_dir = installed_modules_dir(settings)
    try:
        directory = resolve_module_dir(settings, module, extra)
    except ModuleNotInstalledError:
        # Recorded as installed but missing on disk: report it as tampering.
        missing = _verify(settings, session, actor)
        if not missing.ok:
            raise ModuleTamperedError(missing.summary()) from None
        raise
    if directory != installed_dir:
        return directory
    report = _verify(settings, session, actor)
    if not report.ok:
        raise ModuleTamperedError(report.summary())
    return directory


def _verify(settings: Settings, session: Session | None, actor: str) -> IntegrityReport:
    if session is not None:
        return verify_installed(session, settings, actor=actor)
    engine = create_db_engine(settings.database_path)
    try:
        with Session(engine) as own:
            return verify_installed(own, settings, actor=actor)
    finally:
        engine.dispose()


@contextlib.contextmanager
def modules_in_use(
    settings: Settings,
    module: str,
    extra: tuple[Path, ...] | list[Path] = (),
    *,
    session: Session | None = None,
    actor: str = "worker-start",
) -> Iterator[Path]:
    """:func:`verified_module_dir`, then keep the modules from being updated,
    rolled back or removed until the caller's workers are done (WM-25)."""
    with swap_lock(WoobPaths.under(settings.data_dir), exclusive=False):
        yield verified_module_dir(settings, module, extra, session=session, actor=actor)
