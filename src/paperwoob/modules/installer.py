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
   the directories with two renames, records ``module_events`` and the audit.

A crash between the two renames is repaired on the next installation; a
crash after the swap but before the database commit leaves files that do not
match the stored manifest, which the integrity check reports as tampering
(fail safe). Dependencies declared in the index are installed first.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import os
import shutil
import tarfile
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.config import Settings
from paperwoob.db.models import Module, ModuleEvent
from paperwoob.db.types import utcnow
from paperwoob.enums import ModuleEventKind, ModuleStatus
from paperwoob.module_paths import installed_modules_dir, validate_module_name
from paperwoob.modules.catalogue import Offer, offers, refresh_repository, update_module_states
from paperwoob.modules.gpg import GpgvMissingError, GpgvVerifier, SignatureError
from paperwoob.modules.index import clean_text
from paperwoob.modules.repository import (
    MAX_SIGNATURE_BYTES,
    RepositoryClient,
    RepositoryUntrustedError,
    SignatureVerifier,
    TrustedKeyring,
)
from paperwoob.storage import WoobPaths

#: The official ``bouygues`` tarball is 13 KiB; the limits leave a wide margin.
MAX_ARCHIVE_BYTES: Final = 32 * 1024**2
MAX_MEMBERS: Final = 4000
MAX_FILE_BYTES: Final = 16 * 1024**2
MAX_UNPACKED_BYTES: Final = 96 * 1024**2
MAX_PATH_DEPTH: Final = 12
MAX_DEPENDENCY_DEPTH: Final = 10

_SKIPPED_PARTS: Final = frozenset({"__pycache__"})
_SKIPPED_SUFFIXES: Final = (".pyc", ".pyo")


class ModuleInstallError(Exception):
    """The module cannot be installed. The message is safe to show and log."""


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


def extract_module(archive: bytes, name: str, destination: Path) -> dict[str, str]:
    """Extract ``name`` into ``destination/name``; return its integrity manifest."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            members = select_members(tar, name)
            tar.extractall(destination, members=members, filter="data")
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise ModuleInstallError(f"unreadable module archive ({type(exc).__name__})") from None
    module_dir = destination / name
    # The manifest refuses links first, so that chmod never follows one.
    manifest = integrity_manifest(module_dir)
    for root, _dirs, files in os.walk(module_dir, followlinks=False):
        Path(root).chmod(0o700)
        for filename in files:
            (Path(root) / filename).chmod(0o600)
    return manifest


def integrity_manifest(module_dir: Path) -> dict[str, str]:
    """``{relative path: sha256}`` of every file below ``module_dir`` (WM-26).

    Nothing is excluded: a ``__pycache__`` appearing later must be detected,
    since Python may load bytecode without looking at the source.
    """
    manifest: dict[str, str] = {}
    for root, dirs, files in os.walk(module_dir, followlinks=False):
        dirs.sort()
        for dirname in dirs:
            if (Path(root) / dirname).is_symlink():
                raise ModuleInstallError(f"unexpected link: {dirname}")
        for filename in sorted(files):
            path = Path(root) / filename
            if path.is_symlink() or not path.is_file():
                raise ModuleInstallError(f"unexpected file type: {filename}")
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            manifest[path.relative_to(module_dir).as_posix()] = digest.hexdigest()
    return manifest


# --------------------------------------------------------------------------- files on disk


@contextlib.contextmanager
def _installation_lock(paths: WoobPaths) -> Iterator[Path]:
    """One installation at a time, across processes (server and CLI)."""
    staging = paths.root / "staging"
    staging.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(staging / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ModuleInstallError("another module installation is running") from None
        yield staging
    finally:
        os.close(fd)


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


def _swap(staged: Path, target: Path, work: Path) -> None:
    old = work / "old"
    if target.exists():
        target.rename(old)
    try:
        staged.rename(target)
    except OSError:
        if old.exists() and not target.exists():
            old.rename(target)
        raise


def _write_private(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        Path(tmp).replace(path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def archive_path(paths: WoobPaths, name: str, version: str) -> Path:
    return paths.archives / name / f"{version}.tar.gz"


def _keep_archives(
    paths: WoobPaths, name: str, version: str, archive: bytes, signature: bytes
) -> None:
    directory = paths.archives / name
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = archive_path(paths, name, version)
    _write_private(target, archive)
    _write_private(target.with_name(target.name + ".sig"), signature)


def _prune_archives(paths: WoobPaths, name: str, keep: set[str]) -> None:
    directory = paths.archives / name
    if not directory.is_dir():
        return
    for item in directory.iterdir():
        version = item.name.split(".", 1)[0]
        if version not in keep and item.is_file():
            item.unlink()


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
    checker = verifier if verifier is not None else GpgvVerifier.locate()
    paths = WoobPaths.under(settings.data_dir)
    modules_dir = installed_modules_dir(settings)
    http = client if client is not None else RepositoryClient()
    try:
        with _installation_lock(paths) as staging:
            recover_staging(staging, modules_dir)
            winners = offers(session)
            if name not in winners:
                raise ModuleInstallError(
                    f"module {name!r} is not in the catalogue (refresh the repositories)"
                )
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
                results.append(
                    _install_one(
                        session,
                        settings,
                        offer,
                        keyrings[offer.repository.id],
                        http=http,
                        verifier=checker,
                        staging=staging,
                        modules_dir=modules_dir,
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
    modules_dir: Path,
    actor: str,
) -> InstallResult:
    name, version = offer.entry.name, offer.entry.version
    url = f"{offer.repository.url}{name}.tar.gz"
    archive = http.download(url, max_bytes=MAX_ARCHIVE_BYTES)
    signature = http.download(url + ".sig", max_bytes=MAX_SIGNATURE_BYTES)
    try:
        signers = verifier.verify(keyring=keyring.data, data=archive, signature=signature)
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
        raise RepositoryUntrustedError(f"{url}: {exc}") from None

    module = session.get(Module, name)
    from_version = module.installed_version if module is not None else None
    paths = WoobPaths.under(settings.data_dir)
    work = Path(tempfile.mkdtemp(prefix=f"{name}.", dir=staging))
    try:
        manifest = extract_module(archive, name, work / "new")
        # Archives first: a failure here leaves the installed module untouched.
        _keep_archives(paths, name, version, archive, signature)
        modules_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _swap(work / "new" / name, modules_dir / name, work)
    except OSError as exc:
        raise ModuleInstallError(f"cannot write module {name!r} ({exc.strerror})") from None
    finally:
        shutil.rmtree(work, ignore_errors=True)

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
    module.available_version = version
    module.installed_at = utcnow()
    module.integrity_manifest = manifest
    module.status = ModuleStatus.UP_TO_DATE
    module.status_message = None

    event = (
        ModuleEventKind.UPDATE
        if from_version is not None and from_version != version
        else ModuleEventKind.INSTALL
    )
    details = {
        "repository": offer.repository.url,
        "archive_sha256": hashlib.sha256(archive).hexdigest(),
        "signers": list(signers),
        "files": len(manifest),
    }
    session.add(
        ModuleEvent(
            module=name,
            event=event,
            from_version=from_version,
            to_version=version,
            actor=actor,
            details=details,
        )
    )
    audit.record(
        session,
        f"module.{event.value}",
        actor=actor,
        target=name,
        details={"from": from_version, "to": version},
    )
    session.flush()
    update_module_states(session)
    session.commit()
    _prune_archives(paths, name, {version} | ({previous} if previous else set()))
    return InstallResult(
        name=name, event=event, from_version=from_version, to_version=version, signers=signers
    )
