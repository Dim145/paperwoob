"""Installation and update of signed woob modules (WM-21 to WM-27).

woob 3.7 deletes the installed module before extracting the new tarball with
an unfiltered ``tarfile.extractall()`` (``docs/woob-notes.md``). paperwoob
instead, for every module:

1. refreshes the repository index (signed) to learn the version offered;
2. downloads ``<name>.tar.gz`` and its detached signature (bounded) and
   verifies it with the pinned keyring before reading the archive;
3. checks every member while streaming (only regular files and directories
   below ``<name>/``, bounded count and sizes, no duplicates) and drops
   ``__pycache__``;
4. extracts with the ``data`` filter into a staging directory on the same
   filesystem, computes the integrity manifest (SHA-256 of every file);
5. keeps the archive of the current and previous version (rollback), swaps
   the directories, records ``module_events`` and the audit.

The swap uses ``renameat2(RENAME_EXCHANGE)`` (atomic) on Linux, and two
renames where the filesystem does not support it: a crash between them is
repaired at the next operation. The swap and the database update happen
under an exclusive lock that integrity checks share, so a worker start never
sees a half-updated module. Dependencies declared in the index are
installed first.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import hashlib
import io
import os
import shutil
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Final

from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.config import Settings
from paperwoob.db.models import Module, ModuleEvent
from paperwoob.db.types import utcnow
from paperwoob.enums import ModuleEventKind, ModuleStatus, ModuleUpdatePolicy
from paperwoob.module_paths import installed_modules_dir, validate_module_name
from paperwoob.modules.catalogue import (
    Offer,
    offers,
    refresh_repository,
    update_module_states,
)
from paperwoob.modules.gpg import GpgvMissingError, GpgvVerifier, SignatureError
from paperwoob.modules.index import clean_text
from paperwoob.modules.integrity import (
    UnexpectedFileError,
    integrity_manifest,
    operation_lock,
    swap_lock,
)
from paperwoob.modules.repository import (
    MAX_SIGNATURE_BYTES,
    RepositoryClient,
    RepositoryUntrustedError,
    SignatureVerifier,
    TrustedKeyring,
)
from paperwoob.storage import WoobPaths, write_private

#: The official ``bouygues`` tarball is 13 KiB; the limits leave a wide margin.
MAX_ARCHIVE_BYTES: Final = 32 * 1024**2
MAX_MEMBERS: Final = 4000
MAX_FILE_BYTES: Final = 16 * 1024**2
MAX_UNPACKED_BYTES: Final = 96 * 1024**2
MAX_PATH_DEPTH: Final = 12
MAX_DEPENDENCY_DEPTH: Final = 10

_SKIPPED_PARTS: Final = frozenset({"__pycache__"})
_SKIPPED_SUFFIXES: Final = (".pyc", ".pyo")
_AT_FDCWD: Final = -100
_RENAME_EXCHANGE: Final = 2


class ModuleInstallError(Exception):
    """The module cannot be installed. The message is safe to show and log."""


class ArchiveVersionError(ModuleInstallError):
    """The archive is not the version announced by the signed index."""


#: woob stamps a module version with the newest file time of its tree, in the
#: local time of the machine that built the repository (``get_tree_mtime`` in
#: woob 3.7; checked on the official ``bouygues``, ``ameli``, ``payfit``:
#: index = newest file time in UTC + 1 h). The archive URL is not versioned and
#: its signature does not cover the version: comparing both, with room for any
#: time zone, stops a validly signed but older archive (downgrade).
_VERSION_SLACK: Final = timedelta(hours=14, minutes=1)


def archive_matches_version(newest: float, version: str) -> bool:
    try:
        announced = datetime.strptime(version, "%Y%m%d%H%M").replace(tzinfo=UTC)
        built = datetime.fromtimestamp(newest, UTC)
    except (ValueError, OverflowError, OSError):
        return False
    return abs(built - announced) <= _VERSION_SLACK


@dataclass(frozen=True, slots=True)
class InstallResult:
    name: str
    event: ModuleEventKind
    from_version: str | None
    to_version: str
    signers: tuple[str, ...]


# --------------------------------------------------------------------------- archive checks


def _check_path(name: str, member: tarfile.TarInfo) -> PurePosixPath | None:
    """Validated path of ``member``, or None when the member is dropped."""
    raw = member.name
    path = PurePosixPath(raw)
    parts = path.parts
    unsafe = (
        raw.startswith("/")
        or "\\" in raw
        or not parts
        or parts[0] != name
        or len(parts) > MAX_PATH_DEPTH
        or any(part in {".", ".."} or len(part) > 255 for part in parts)
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
    )
    if unsafe:
        raise ModuleInstallError(f"unexpected path in the archive: {clean_text(raw, 200)!r}")
    if _SKIPPED_PARTS.intersection(parts) or raw.endswith(_SKIPPED_SUFFIXES):
        return None
    return path


def select_members(tar: tarfile.TarFile, name: str) -> list[tarfile.TarInfo]:
    """Check members while streaming; stop at the first problem (bounded work)."""
    selected: list[tarfile.TarInfo] = []
    seen: set[PurePosixPath] = set()
    total = 0
    has_init = False
    for count, member in enumerate(tar, start=1):
        if count > MAX_MEMBERS:
            raise ModuleInstallError(f"more than {MAX_MEMBERS} entries in the archive")
        path = _check_path(name, member)
        if member.isreg():
            # Counted even when dropped: skipping a member decompresses it too.
            if member.size > MAX_FILE_BYTES:
                raise ModuleInstallError(
                    f"a file of the archive is larger than {MAX_FILE_BYTES} bytes"
                )
            total += member.size
            if total > MAX_UNPACKED_BYTES:
                raise ModuleInstallError(f"the archive expands beyond {MAX_UNPACKED_BYTES} bytes")
        if path is None:
            continue
        if path in seen:
            raise ModuleInstallError(f"duplicate entry in the archive: {clean_text(str(path))!r}")
        seen.add(path)
        if member.isdir():
            selected.append(member)
            continue
        if not member.isreg():
            raise ModuleInstallError("links and special files are refused in module archives")
        has_init = has_init or path == PurePosixPath(name, "__init__.py")
        selected.append(member)
    if not has_init:
        raise ModuleInstallError(f"the archive does not contain the module {name!r}")
    return selected


def extract_module(
    archive: bytes, name: str, destination: Path, *, version: str | None = None
) -> dict[str, str]:
    """Extract ``name`` into ``destination/name``; return its integrity manifest.

    With ``version``, the archive must be that version (see
    :func:`archive_matches_version`)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            members = select_members(tar, name)
            newest = max(member.mtime for member in members if member.isreg())
            if version is not None and not archive_matches_version(newest, version):
                raise ArchiveVersionError(
                    f"the archive of {name} is not version {version} announced by the signed "
                    "index (older archive served?): refused"
                )
            tar.extractall(destination, members=members, filter="data")
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise ModuleInstallError(f"unreadable module archive ({type(exc).__name__})") from None
    module_dir = destination / name
    try:
        # The manifest refuses links first, so that chmod never follows one.
        manifest = integrity_manifest(module_dir)
    except UnexpectedFileError as exc:
        raise ModuleInstallError(str(exc)) from None
    for root, _dirs, files in os.walk(module_dir, followlinks=False):
        Path(root).chmod(0o700)
        for filename in files:
            (Path(root) / filename).chmod(0o600)
    return manifest


# --------------------------------------------------------------------------- files on disk


def recover_staging(staging: Path, modules_dir: Path) -> list[str]:
    """Put back modules moved aside by an interrupted swap; clear the staging area."""
    restored: list[str] = []
    for work in staging.iterdir():
        if not work.is_dir() or work.is_symlink():
            continue
        name = work.name.split(".", 1)[0]
        old = work / "old"
        target = modules_dir / name
        if old.is_dir() and not target.exists():
            with contextlib.suppress(ValueError, OSError):
                validate_module_name(name)
                old.rename(target)
                restored.append(name)
        shutil.rmtree(work, ignore_errors=True)
    return restored


def _exchange(first: Path, second: Path) -> bool:
    """Atomically exchange two paths (Linux ``renameat2``); False if unsupported."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
    except (OSError, AttributeError):
        return False
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    result = renameat2(
        _AT_FDCWD, os.fsencode(first), _AT_FDCWD, os.fsencode(second), _RENAME_EXCHANGE
    )
    if result == 0:
        return True
    code = ctypes.get_errno()
    if code in {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP}:
        return False
    raise OSError(code, os.strerror(code))


def _swap(staged: Path, target: Path, work: Path) -> Callable[[], None]:
    """Put ``staged`` in place of ``target``; return how to undo it."""
    if target.exists() and _exchange(staged, target):
        # The old version is now at ``staged`` and goes away with ``work``.
        def exchange_back() -> None:
            _exchange(staged, target)

        return exchange_back
    old = work / "old"
    if target.exists():
        target.rename(old)
    try:
        staged.rename(target)
    except OSError:
        if old.exists() and not target.exists():
            old.rename(target)
        raise

    def undo() -> None:
        target.rename(work / "failed")
        if old.exists():
            old.rename(target)

    return undo


def archive_path(paths: WoobPaths, name: str, version: str) -> Path:
    return paths.archives / name / f"{version}.tar.gz"


def read_archive(paths: WoobPaths, name: str, version: str) -> tuple[bytes, bytes] | None:
    path = archive_path(paths, name, version)
    signature = path.with_name(path.name + ".sig")
    if not path.is_file() or not signature.is_file():
        return None
    if path.stat().st_size > MAX_ARCHIVE_BYTES or signature.stat().st_size > MAX_SIGNATURE_BYTES:
        return None
    return path.read_bytes(), signature.read_bytes()


def _keep_archive(
    paths: WoobPaths, name: str, version: str, archive: bytes, signature: bytes
) -> None:
    target = archive_path(paths, name, version)
    write_private(target, archive)
    write_private(target.with_name(target.name + ".sig"), signature)


def prune_archives(paths: WoobPaths, name: str, keep: set[str]) -> None:
    directory = paths.archives / name
    if not directory.is_dir():
        return
    for item in directory.iterdir():
        version = item.name.split(".", 1)[0]
        if version not in keep and item.is_file():
            item.unlink()


def verify_archive(
    session: Session,
    verifier: SignatureVerifier,
    keyring: TrustedKeyring,
    *,
    name: str,
    version: str,
    archive: bytes,
    signature: bytes,
    actor: str,
) -> tuple[str, ...]:
    try:
        return verifier.verify(keyring=keyring.data, data=archive, signature=signature)
    except GpgvMissingError:
        raise
    except SignatureError as exc:
        audit.record(
            session,
            "module.signature_refused",
            actor=actor,
            target=name,
            details={"version": version, "error": str(exc)},
        )
        session.commit()
        raise RepositoryUntrustedError(f"{name} {version}: {exc}") from None


def deploy(
    session: Session,
    paths: WoobPaths,
    staging: Path,
    modules_dir: Path,
    *,
    name: str,
    version: str,
    archive: bytes,
    signature: bytes,
    record: Callable[[dict[str, str]], None],
    check_version: bool = False,
) -> dict[str, str]:
    """Extract a verified archive and swap it in; ``record`` updates the database.

    ``record`` runs under the exclusive swap lock, then the session is
    committed before the lock is released.
    """
    work = Path(tempfile.mkdtemp(prefix=f"{name}.", dir=staging))
    try:
        manifest = extract_module(
            archive, name, work / "new", version=version if check_version else None
        )
        # Archives first: a failure here leaves the installed module untouched.
        _keep_archive(paths, name, version, archive, signature)
        modules_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with swap_lock(paths, exclusive=True):
            undo = _swap(work / "new" / name, modules_dir / name, work)
            try:
                record(manifest)
                session.flush()
                update_module_states(session)
                session.commit()
            except BaseException:
                # Files and database stay consistent: the previous files return.
                session.rollback()
                undo()
                raise
    except OSError as exc:
        raise ModuleInstallError(f"cannot write module {name!r} ({exc.strerror})") from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return manifest


def log_event(
    session: Session,
    *,
    name: str,
    event: ModuleEventKind,
    from_version: str | None,
    to_version: str | None,
    actor: str,
    details: dict[str, object],
) -> None:
    session.add(
        ModuleEvent(
            module=name,
            event=event,
            from_version=from_version,
            to_version=to_version,
            actor=actor,
            details=details,
        )
    )
    audit.record(
        session,
        f"module.{event.value}",
        actor=actor,
        target=name,
        details={"from": from_version, "to": to_version},
    )


# --------------------------------------------------------------------------- installation


def _plan(name: str, winners: dict[str, Offer], session: Session) -> list[str]:
    """Missing dependencies first (depth first), then the requested module."""
    order: list[str] = []
    visiting: set[str] = set()

    def visit(current: str, depth: int, *, requested: bool) -> None:
        if current in order or current in visiting:
            return
        if depth > MAX_DEPENDENCY_DEPTH:
            raise ModuleInstallError(f"dependency chain of {name!r} is too deep")
        offer = winners.get(current)
        if offer is None:
            raise ModuleInstallError(
                f"module {current!r} is not in the catalogue (refresh the repositories)"
            )
        if not offer.entry.compatible:
            raise ModuleInstallError(
                f"module {current!r} needs another woob version ({offer.entry.woob_spec})"
            )
        visiting.add(current)
        for dependency in offer.entry.dependencies:
            visit(dependency, depth + 1, requested=False)
        visiting.discard(current)
        module = session.get(Module, current)
        if requested or module is None or module.installed_version is None:
            order.append(current)

    visit(name, 0, requested=True)
    return order


def _refuse_frozen(module: Module | None, offer: Offer) -> None:
    if (
        module is not None
        and module.installed_version is not None
        and module.update_policy is ModuleUpdatePolicy.FROZEN
        and module.installed_version != offer.entry.version
    ):
        raise ModuleInstallError(
            f"module {module.name!r} is frozen at version {module.installed_version}: "
            "change its update policy before updating it"
        )


def install_module(
    session: Session,
    settings: Settings,
    name: str,
    *,
    actor: str,
    client: RepositoryClient | None = None,
    verifier: SignatureVerifier | None = None,
) -> list[InstallResult]:
    """Install or update ``name`` and its missing dependencies. Commits the session."""
    try:
        validate_module_name(name)
    except ValueError as exc:
        raise ModuleInstallError(str(exc)) from None
    checker = (
        verifier if verifier is not None else GpgvVerifier.locate(settings.worker_sandbox.value)
    )
    paths = WoobPaths.under(settings.data_dir)
    modules_dir = installed_modules_dir(settings)
    http = client if client is not None else RepositoryClient()
    try:
        with operation_lock(paths) as staging:
            recover_staging(staging, modules_dir)
            winners = offers(session)
            if name not in winners:
                raise ModuleInstallError(
                    f"module {name!r} is not in the catalogue (refresh the repositories)"
                )
            _refuse_frozen(session.get(Module, name), winners[name])
            keyrings: dict[int, TrustedKeyring] = {}
            # Fresh signed index: the tarball URL is not versioned.
            refreshed = refresh_repository(
                session,
                settings,
                winners[name].repository,
                actor=actor,
                client=http,
                verifier=checker,
            )
            keyrings[refreshed.repository_id] = refreshed.index.keyring
            winners = offers(session)
            results: list[InstallResult] = []
            for item in _plan(name, winners, session):
                offer = winners[item]
                if offer.repository.id not in keyrings:
                    other = refresh_repository(
                        session,
                        settings,
                        offer.repository,
                        actor=actor,
                        client=http,
                        verifier=checker,
                    )
                    keyrings[other.repository_id] = other.index.keyring
                    offer = offers(session)[item]
                _refuse_frozen(session.get(Module, item), offer)
                results.append(
                    _install_one(
                        session,
                        settings,
                        offer,
                        keyrings[offer.repository.id],
                        http=http,
                        verifier=checker,
                        staging=staging,
                        actor=actor,
                    )
                )
            return results
    finally:
        if client is None:
            http.close()


def _install_one(
    session: Session,
    settings: Settings,
    offer: Offer,
    keyring: TrustedKeyring,
    *,
    http: RepositoryClient,
    verifier: SignatureVerifier,
    staging: Path,
    actor: str,
) -> InstallResult:
    name, version = offer.entry.name, offer.entry.version
    url = f"{offer.repository.url}{name}.tar.gz"
    archive = http.download(url, max_bytes=MAX_ARCHIVE_BYTES)
    signature = http.download(url + ".sig", max_bytes=MAX_SIGNATURE_BYTES)
    signers = verify_archive(
        session,
        verifier,
        keyring,
        name=name,
        version=version,
        archive=archive,
        signature=signature,
        actor=actor,
    )
    paths = WoobPaths.under(settings.data_dir)
    module = session.get(Module, name)
    from_version = module.installed_version if module is not None else None
    event = (
        ModuleEventKind.UPDATE
        if from_version is not None and from_version != version
        else ModuleEventKind.INSTALL
    )

    def record(manifest: dict[str, str]) -> None:
        nonlocal module
        if module is None:
            module = Module(name=name)
            session.add(module)
        if from_version is not None and from_version != version:
            module.previous_version = from_version
        previous = module.previous_version
        previous_archive = archive_path(paths, name, previous) if previous else None
        module.previous_version_archive = (
            str(previous_archive) if previous_archive and previous_archive.is_file() else None
        )
        module.repository_id = offer.repository.id
        module.installed_version = version
        module.installed_at = utcnow()
        module.integrity_manifest = manifest
        module.status = ModuleStatus.UP_TO_DATE
        module.status_message = None
        log_event(
            session,
            name=name,
            event=event,
            from_version=from_version,
            to_version=version,
            actor=actor,
            details={
                "repository": offer.repository.url,
                "archive_sha256": hashlib.sha256(archive).hexdigest(),
                "signers": list(signers),
                "files": len(manifest),
            },
        )

    try:
        deploy(
            session,
            paths,
            staging,
            installed_modules_dir(settings),
            name=name,
            version=version,
            archive=archive,
            signature=signature,
            record=record,
            check_version=True,
        )
    except ArchiveVersionError as exc:
        audit.record(
            session,
            "module.version_mismatch",
            actor=actor,
            target=name,
            details={"version": version, "error": str(exc)},
        )
        session.commit()
        raise
    installed = session.get(Module, name)
    previous = installed.previous_version if installed is not None else None
    prune_archives(paths, name, {version} | ({previous} if previous else set()))
    return InstallResult(
        name=name, event=event, from_version=from_version, to_version=version, signers=signers
    )
